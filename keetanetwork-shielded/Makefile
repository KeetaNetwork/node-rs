.PHONY: all test lint check-no-curves vectors wasm wasm-test wasm-bindgen-cli clean

WASM_BINDGEN_VERSION := 0.2.125
TOOLS := $(CURDIR)/target/tools
WASM_BINDGEN ?= $(firstword $(wildcard $(TOOLS)/bin/wasm-bindgen) wasm-bindgen)
WASM_TARGET := target/wasm32-unknown-unknown/release/keetanetwork_shielded_wasm.wasm

all: test lint check-no-curves wasm wasm-test

test:
	cargo test --workspace
	cargo test -p keetanetwork-shielded-verifier --features contract --release

lint:
	cargo clippy --workspace --all-targets -- -D warnings
	cargo clippy -p keetanetwork-shielded-verifier --all-targets --features contract -- -D warnings
	cargo clippy -p keetanetwork-shielded-wasm --target wasm32-unknown-unknown -- -D warnings

check-no-curves:
	./scripts/check-no-curves.sh

# Rewrites vectors/*.json from the fixed inputs in core/tests/vectors.rs.
vectors:
	KEETA_SHIELDED_WRITE_VECTORS=1 cargo test -p keetanetwork-shielded-core --test vectors

# The wasm-bindgen CLI must match the wasm-bindgen crate in Cargo.lock.
wasm-bindgen-cli:
	@if ! "$(WASM_BINDGEN)" --version 2>/dev/null | grep -q " $(WASM_BINDGEN_VERSION)$$"; then \
		cargo install wasm-bindgen-cli --version $(WASM_BINDGEN_VERSION) --locked --root "$(TOOLS)"; \
	fi

# pkg/ for browsers (target web, rewritten so that each instantiate() makes a separate instance), pkg-node/ for
# Node.js; each with SHA256SUMS of its files.
wasm: wasm-bindgen-cli
	cargo build -p keetanetwork-shielded-wasm --target wasm32-unknown-unknown --release
	$(eval WASM_BINDGEN := $(firstword $(wildcard $(TOOLS)/bin/wasm-bindgen) wasm-bindgen))
	"$(WASM_BINDGEN)" --target web --out-dir wasm/pkg --out-name keetanetwork_shielded_wasm $(WASM_TARGET)
	node wasm/scripts/instance-glue.mjs wasm/pkg
	"$(WASM_BINDGEN)" --target nodejs --out-dir wasm/pkg-node --out-name keetanetwork_shielded_wasm $(WASM_TARGET)
	cd wasm/pkg && rm -f SHA256SUMS && shasum -a 256 keetanetwork_shielded_wasm* > SHA256SUMS
	cd wasm/pkg-node && rm -f SHA256SUMS && shasum -a 256 keetanetwork_shielded_wasm* > SHA256SUMS

# Checks the Node.js package against the published vectors, and the browser package's zeroing and separate instances.
wasm-test: wasm
	node wasm/tests/vectors.test.mjs
	node wasm/tests/zeroing.test.mjs

clean:
	cargo clean
	rm -rf wasm/pkg wasm/pkg-node
