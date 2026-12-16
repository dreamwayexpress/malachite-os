#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

# Malachite-NetSec Custom LLM Trainer & GGUF Exporter
# Runs cleanly inside a cached AMD ROCm Podman container.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROCM_IMG="${ROCM_IMAGE:-docker.io/rocm/dev-ubuntu-24.04:7.2.4-complete}"
BASE_MODEL="${BASE_MODEL:-Qwen/Qwen2.5-3B-Instruct}"
MODEL_TAG="${MODEL_TAG:-malachite-netsec-3b-v4}"
EPOCHS="${EPOCHS:-3}"
LLAMA_CPP_DIR="${LLAMA_CPP_DIR:-}"

if [[ -r /sys/class/drm/card1/device/mem_info_vram_total ]]; then
    TOTAL_MB=$(( $(cat /sys/class/drm/card1/device/mem_info_vram_total) / 1024 / 1024 ))
    USED_MB=$(( $(cat /sys/class/drm/card1/device/mem_info_vram_used) / 1024 / 1024 ))
    FREE_MB=$(( TOTAL_MB - USED_MB ))
    echo "==> ROCm GPU VRAM: ${FREE_MB} MB free / ${TOTAL_MB} MB total"
    if (( FREE_MB < 10000 )); then
        echo "ERROR: Less than 10 GB VRAM free (${USED_MB} MB currently in use). Stop other GPU workloads first."
        exit 1
    fi
fi

echo "==> [1/4] Generating verified Malachite-NetSec dataset..."
python3 "${REPO_ROOT}/training/generate_dataset.py"

echo "==> [2/4] Launching ROCm BF16 LoRA training (${BASE_MODEL}, ${EPOCHS} epochs)..."
mkdir -p "${REPO_ROOT}/training/out/${MODEL_TAG}" "${HOME}/.cache/huggingface"

podman run --rm \
    --security-opt label=disable \
    --device=/dev/kfd \
    --device=/dev/dri \
    --group-add keep-groups \
    --ipc=host \
    -e HSA_OVERRIDE_GFX_VERSION=11.0.0 \
    -e HF_HOME=/hf-cache \
    -v "${REPO_ROOT}:/workspace:rw" \
    -v "${HOME}/.cache/huggingface:/hf-cache:rw" \
    -w /workspace \
    "${ROCM_IMG}" \
    bash -lc "
        set -euo pipefail
        if [[ ! -x /workspace/training/.venv-rocm/bin/python ]]; then
            apt-get update -qq && apt-get install -y -qq python3-venv python3-pip >/dev/null
            python3 -m venv /workspace/training/.venv-rocm
            /workspace/training/.venv-rocm/bin/pip install --upgrade pip
            /workspace/training/.venv-rocm/bin/pip install torch --index-url https://download.pytorch.org/whl/rocm7.1
            /workspace/training/.venv-rocm/bin/pip install transformers peft datasets accelerate safetensors sentencepiece gguf
        fi
        /workspace/training/.venv-rocm/bin/python /workspace/training/train_rocm.py \
            --base-model '${BASE_MODEL}' \
            --out-dir '/workspace/training/out/${MODEL_TAG}' \
            --epochs '${EPOCHS}'
        /workspace/training/.venv-rocm/bin/python /workspace/training/eval_model.py \
            --model-dir '/workspace/training/out/${MODEL_TAG}/merged_hf'
    "

MERGED_DIR="${REPO_ROOT}/training/out/${MODEL_TAG}/merged_hf"
GGUF_F16="${REPO_ROOT}/training/out/${MODEL_TAG}/${MODEL_TAG}-f16.gguf"
QUANT="${QUANT:-Q6_K}"
GGUF_OUT="${REPO_ROOT}/training/out/${MODEL_TAG}/${MODEL_TAG}-${QUANT,,}.gguf"

if [[ -n "${LLAMA_CPP_DIR}" && -f "${LLAMA_CPP_DIR}/convert_hf_to_gguf.py" && -d "${MERGED_DIR}" ]]; then
    echo "==> [3/4] Converting merged checkpoint to GGUF F16 via llama.cpp..."
    podman run --rm \
        --security-opt label=disable \
        -v "${REPO_ROOT}:/workspace:rw" \
        -v "${LLAMA_CPP_DIR}:/llama_cpp:ro" \
        -w /workspace \
        "${ROCM_IMG}" \
        /workspace/training/.venv-rocm/bin/python /llama_cpp/convert_hf_to_gguf.py \
            "/workspace/training/out/${MODEL_TAG}/merged_hf" \
            --outfile "/workspace/training/out/${MODEL_TAG}/${MODEL_TAG}-f16.gguf" \
            --outtype f16

    if [[ -x "${LLAMA_CPP_DIR}/build/bin/llama-quantize" ]]; then
        echo "==> [4/4] Quantizing to ${QUANT}..."
        podman run --rm \
            --security-opt label=disable \
            -v "${REPO_ROOT}:/workspace:rw" \
            -v "${LLAMA_CPP_DIR}:${LLAMA_CPP_DIR}:ro" \
            -w /workspace \
            "${ROCM_IMG}" \
            "${LLAMA_CPP_DIR}/build/bin/llama-quantize" \
                "/workspace/training/out/${MODEL_TAG}/${MODEL_TAG}-f16.gguf" \
                "/workspace/training/out/${MODEL_TAG}/${MODEL_TAG}-${QUANT,,}.gguf" \
                "${QUANT}"
        echo "  GGUF ${QUANT} ready: ${GGUF_OUT}"
    else
        echo "==> F16 GGUF ready at ${GGUF_F16}"
    fi
fi
