.PHONY: test build interop asm timecop dudect bench charts lint all

test:
	cargo fmt --manifest-path rust/Cargo.toml -- --check
	cargo clippy --manifest-path rust/Cargo.toml --all-targets -- -D warnings
	cargo test --manifest-path rust/Cargo.toml

build:
	cargo build --manifest-path rust/Cargo.toml --release

interop: build
	python3 scripts/interop_openssl.py

asm:
	python3 scripts/audit_asm.py

timecop: build
	python3 scripts/run_timecop.py

dudect: build
	python3 scripts/run_dudect.py

bench: build
	./rust/target/release/mlkem-cli bench --iters 500 --json-out results/perf.json

charts:
	python3 scripts/plot_ct.py

lint:
	ruff check scripts
	mypy --strict scripts

all: test build asm timecop dudect bench charts lint
