# Once just v1.39.0 is widely deployed, simplify with the `read` function.
NIGHTLY_VERSION := trim(read(justfile_directory() / "nightly-version"))

_default:
  @just --list

# Check the crate.
check:
  cargo check --all-targets

# Build the crate.
build:
  cargo build --all-targets

# Test the crate.
test:
  cargo test

# Lint the crate.
lint:
  cargo +{{NIGHTLY_VERSION}} clippy --all-targets --all-features -- --deny warnings

# Run cargo fmt
fmt:
  cargo +{{NIGHTLY_VERSION}} fmt --all --manifest-path native/Cargo.toml

# Generate documentation.
docsrs *flags:
  RUSTDOCFLAGS="--cfg docsrs -D warnings -D rustdoc::broken-intra-doc-links" cargo +{{NIGHTLY_VERSION}} doc --all-features --no-deps {{flags}}

# Update the minimal and maximum lock files (needs cargo-rbmt).
[group('tools')]
update-lock-files:
  cargo rbmt lock

# Test the oldest supported Rust and dependencies, then the newest (needs cargo-rbmt).
[group('ci')]
ci-test:
  cargo rbmt test --toolchain msrv --lockfile minimal
  cargo rbmt test --toolchain stable --lockfile maximum

# Compare the crate with the DLEQ module of a libsecp256k1 checkout.
[group('tools')]
compare secp_path:
  SECP256K1_SRC="$(realpath {{quote(secp_path)}})" cargo test --manifest-path native/Cargo.toml
