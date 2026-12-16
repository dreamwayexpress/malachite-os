.PHONY: help dev-backend dev-web build-backend build-web test test-rust build-ebpf image qemu clean

help:
	@echo "MalachiteRouter build & development targets:"
	@echo "  make dev-backend   - Run malachited in live dev simulation mode on :8443"
	@echo "  make dev-web       - Run React/Vite Web UI dev server on :5173"
	@echo "  make build-backend - Build release malachited binary"
	@echo "  make build-ebpf    - Compile Aya eBPF XDP/TC bytecode (requires nightly + bpf-linker)"
	@echo "  make build-web     - Build production Web UI bundle into web/dist"
	@echo "  make test          - Run Rust & Web UI checks/tests"
	@echo "  make image         - Build immutable x86_64 Debian A/B image via mkosi"
	@echo "  make qemu          - Boot x86_64 MalachiteRouter image in multi-NIC QEMU testbed"

dev-backend:
	cargo run --bin malachited -- --dev-sim --listen 127.0.0.1:8443

dev-web:
	cd web && npm run dev

build-backend:
	cargo build --release --bin malachited

build-ebpf:
	cargo +nightly build --manifest-path crates/malachite-ebpf/Cargo.toml \
		--target bpfel-unknown-none -Z build-std=core --release

build-web:
	cd web && npm run build

test: test-rust
	cd web && npm run typecheck && npm run build

test-rust:
	cargo test --workspace --exclude malachite-ebpf

image: build-backend build-web
	./os/scripts/build-image.sh

flash:
	./os/scripts/flash-usb.sh

qemu:
	./os/qemu/run-vm.sh

clean:
	cargo clean
	rm -rf web/dist os/mkosi/mkosi.output
