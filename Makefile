.PHONY: check test

check: test

test:
	cargo test --locked --workspace --all-targets
