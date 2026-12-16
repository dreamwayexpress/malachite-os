#!/usr/bin/env python3
"""Malachite-NetSec BF16 LoRA Fine-Tuner for AMD Radeon RX 7900 XTX 24GB (ROCm).

Trains Qwen2.5-3B-Instruct (on-box bare-metal CPU target) or Qwen2.5-7B-Instruct /
Qwen3-4B / Qwen3-8B in full BF16 with LoRA (zero bitsandbytes fragility on ROCm),
merges the LoRA weights cleanly into full safetensors ready for GGUF Q4_K_M export.
"""

import argparse
import json
import os
from pathlib import Path

import torch
from datasets import Dataset
from peft import LoraConfig, get_peft_model
from transformers import (
    AutoModelForCausalLM,
    AutoTokenizer,
    DataCollatorForSeq2Seq,
    Trainer,
    TrainingArguments,
)


def load_jsonl(path: Path) -> list[dict]:
    rows = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def tokenize_chat_row(row: dict, tokenizer, max_len: int) -> dict:
    messages = row["messages"]
    prompt_msgs = messages[:-1]
    full_text = tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=False)
    prompt_text = tokenizer.apply_chat_template(prompt_msgs, tokenize=False, add_generation_prompt=True)

    full_ids = tokenizer(full_text, truncation=True, max_length=max_len, add_special_tokens=False)["input_ids"]
    prompt_ids = tokenizer(prompt_text, truncation=True, max_length=max_len, add_special_tokens=False)["input_ids"]

    if len(full_ids) <= len(prompt_ids):
        raise ValueError(f"Prompt ({len(prompt_ids)} toks) consumed entire sequence (max_len={max_len})")

    # Mask system + user prompt tokens (-100) so loss trains strictly on assistant responses
    labels = [-100] * len(prompt_ids) + full_ids[len(prompt_ids):]
    return {
        "input_ids": full_ids,
        "attention_mask": [1] * len(full_ids),
        "labels": labels,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Train Malachite-NetSec LoRA on AMD RX 7900 XTX (ROCm)")
    ap.add_argument("--base-model", default="Qwen/Qwen2.5-3B-Instruct")
    ap.add_argument("--train-file", default="training/data/train.jsonl")
    ap.add_argument("--eval-file", default="training/data/eval.jsonl")
    ap.add_argument("--feedback-file", default="training/data/router_feedback.jsonl")
    ap.add_argument("--out-dir", default="training/out/malachite-netsec-3b")
    ap.add_argument("--epochs", type=int, default=3)
    ap.add_argument("--lr", type=float, default=1.5e-4)
    ap.add_argument("--batch-size", type=int, default=4)
    ap.add_argument("--grad-accum", type=int, default=4)
    ap.add_argument("--max-len", type=int, default=1024)
    ap.add_argument("--lora-r", type=int, default=32)
    ap.add_argument("--lora-alpha", type=int, default=64)
    ap.add_argument("--lora-dropout", type=float, default=0.05)
    ap.add_argument("--neftune-alpha", type=float, default=5.0)
    ap.add_argument("--label-smoothing", type=float, default=0.0)
    ap.add_argument("--max-grad-norm", type=float, default=0.5)
    ap.add_argument("--eval-steps", type=int, default=50)
    args = ap.parse_args()

    print(f"=== Malachite-NetSec ROCm BF16 LoRA Trainer ===")
    print(f"  PyTorch: {torch.__version__} | HIP: {getattr(torch.version, 'hip', None)}")
    if not torch.cuda.is_available():
        raise RuntimeError("No ROCm/CUDA GPU visible to PyTorch! Pass --device=/dev/kfd --device=/dev/dri.")
    print(f"  GPU: {torch.cuda.get_device_name(0)} ({torch.cuda.get_device_properties(0).total_memory // (1024**2)} MiB)")
    print(f"  Base model: {args.base_model}")

    train_rows = load_jsonl(Path(args.train_file))
    fb_path = Path(args.feedback_file)
    already_has_live = any(r.get("category") == "live_router_baseline" for r in train_rows)
    if fb_path.exists() and not already_has_live:
        fb_rows = load_jsonl(fb_path)
        print(f"  + Merging {len(fb_rows)} live router baseline examples from {fb_path}")
        train_rows.extend(fb_rows)
    eval_rows = load_jsonl(Path(args.eval_file))
    print(f"  Dataset: {len(train_rows)} train / {len(eval_rows)} eval examples")

    tokenizer = AutoTokenizer.from_pretrained(args.base_model, trust_remote_code=True)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    train_ds = Dataset.from_list([tokenize_chat_row(r, tokenizer, args.max_len) for r in train_rows])
    eval_ds = Dataset.from_list([tokenize_chat_row(r, tokenizer, args.max_len) for r in eval_rows])

    model = AutoModelForCausalLM.from_pretrained(
        args.base_model,
        dtype=torch.bfloat16,
        device_map="auto",
        trust_remote_code=True,
    )
    model.config.use_cache = False
    model.gradient_checkpointing_enable(gradient_checkpointing_kwargs={"use_reentrant": False})
    model.enable_input_require_grads()

    lora_cfg = LoraConfig(
        r=args.lora_r,
        lora_alpha=args.lora_alpha,
        lora_dropout=args.lora_dropout,
        bias="none",
        task_type="CAUSAL_LM",
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
    )
    model = get_peft_model(model, lora_cfg)
    model.print_trainable_parameters()

    out_dir = Path(args.out_dir)
    lora_dir = out_dir / "lora_adapter"
    merged_dir = out_dir / "merged_hf"

    steps_per_epoch = max(1, len(train_ds) // (args.batch_size * args.grad_accum))
    warmup_steps = max(10, int(0.10 * steps_per_epoch * args.epochs))

    targs = TrainingArguments(
        output_dir=str(out_dir / "checkpoints"),
        num_train_epochs=args.epochs,
        per_device_train_batch_size=args.batch_size,
        per_device_eval_batch_size=args.batch_size,
        gradient_accumulation_steps=args.grad_accum,
        learning_rate=args.lr,
        weight_decay=0.01,
        max_grad_norm=args.max_grad_norm,
        lr_scheduler_type="cosine",
        warmup_steps=warmup_steps,
        neftune_noise_alpha=args.neftune_alpha,
        label_smoothing_factor=args.label_smoothing,
        bf16=True,
        logging_steps=10,
        eval_strategy="steps",
        eval_steps=args.eval_steps,
        save_strategy="steps",
        save_steps=args.eval_steps,
        load_best_model_at_end=True,
        metric_for_best_model="eval_loss",
        greater_is_better=False,
        save_total_limit=2,
        report_to="none",
        dataloader_num_workers=2,
    )

    collator = DataCollatorForSeq2Seq(tokenizer=tokenizer, padding=True, pad_to_multiple_of=8)
    trainer = Trainer(
        model=model,
        args=targs,
        train_dataset=train_ds,
        eval_dataset=eval_ds,
        data_collator=collator,
    )

    trainer.train()

    lora_dir.mkdir(parents=True, exist_ok=True)
    model.save_pretrained(str(lora_dir))
    tokenizer.save_pretrained(str(lora_dir))
    print(f"Saved LoRA adapter -> {lora_dir}")

    print("Merging LoRA weights into full BF16 HuggingFace checkpoint...")
    merged = model.merge_and_unload()
    merged_dir.mkdir(parents=True, exist_ok=True)
    merged.save_pretrained(str(merged_dir), safe_serialization=True)
    tokenizer.save_pretrained(str(merged_dir))
    print(f"Saved merged HF model -> {merged_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
