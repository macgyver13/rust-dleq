# rust-dleq

BIP-374 DLEQ (Discrete Log Equality) proof implementation for Bitcoin.

## Overview

This library implements [BIP-374](https://github.com/bitcoin/bips/blob/master/bip-0374.mediawiki) DLEQ proofs, which prove that the same discrete logarithm relationship holds across two different bases without revealing the private key. DLEQ proofs are primarily used in [BIP-352 Silent Payments](https://github.com/bitcoin/bips/blob/master/bip-0352.mediawiki) to verify correct ECDH computation.

**Implementation Status:** This crate is based on [libsecp256k1 PR #1802](https://github.com/bitcoin-core/secp256k1/pull/1802) and is planned to be upstreamed to [rust-secp256k1](https://git.rust-bitcoin.org/rust-bitcoin/rust-secp256k1) as this implementation matures. [Contributions](#contributing) are welcome!

This crate has not been independently audited. Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Features

- Written in Rust, with rust-secp256k1 doing the elliptic curve operations
- BIP-374 v0.3.1 compliant with test vectors
- Type-safe `DleqProof` wrapper
- Optional serde support

## Installation

```toml
[dependencies]
rust-dleq = "0.1"
secp256k1 = "0.29"
```

## Usage

```rust
use rust_dleq::{generate_dleq_proof, verify_dleq_proof};
use secp256k1::{rand, PublicKey, Secp256k1, SecretKey};

let secp = Secp256k1::new();

// a: your secret key, A = a*G
let seckey = SecretKey::from_slice(&[0x01; 32])?;
let pubkey_a = PublicKey::from_secret_key(&secp, &seckey);

// B: the base point, the recipient's scan key in silent payments
let pubkey_b = PublicKey::from_secret_key(&secp,
    &SecretKey::from_slice(&[0x02; 32])?);

// Fresh randomness for every proof (needs secp256k1's rand-std feature)
let aux_rand: [u8; 32] = rand::random();

// Also returns C = a*B, the ECDH share in silent payments
let (proof, pubkey_c) = generate_dleq_proof(&secp, &seckey, &pubkey_b, &aux_rand, None)?;

let is_valid = verify_dleq_proof(&secp, &proof, &pubkey_a, &pubkey_b, &pubkey_c, None);
assert!(is_valid);
```

## API

**Types:**

- `DleqProof` - Type-safe 64-byte proof wrapper with serde support

**Functions:**

- `generate_dleq_proof(secp, seckey, pubkey_b, aux_rand, msg)` - Generate proof, returns `(proof, pubkey_c)` where C = a*B
- `verify_dleq_proof(secp, proof, pubkey_a, pubkey_b, pubkey_c, msg)` - Verify proof that A = a*G and C = a*B

**Cargo Features:**

- `serde` - Serialization support
- `std` (default) - Standard library. Without it the crate still needs `alloc`.

## Testing

This project uses [`just`](https://github.com/casey/just) for task running:

```bash
just test
```

The BIP-374 test vectors are in `tests/data`.

The unpublished [`native`](https://github.com/macgyver13/rust-dleq/tree/master/native) crate binds the DLEQ module from libsecp256k1 PR #1802. Its tests check that both implementations produce the same proofs and accept or reject the same inputs. Run them against a checkout of that PR before a release and after any change to the proof code:

```bash
just compare /path/to/secp256k1
```

The last comparison was against `9b5e5e61978a60411b70ce0b904d7cd8aee5277a`.

## Contributing

Contributions are welcome! Please ensure:

```bash
just fmt     # Format code
just lint    # Run clippy
just test    # All tests pass
```

## Resources

- [BIP-374: Discrete Log Equality Proofs](https://github.com/bitcoin/bips/blob/master/bip-0374.mediawiki)
- [BIP-352: Silent Payments](https://github.com/bitcoin/bips/blob/master/bip-0352.mediawiki)
- [libsecp256k1 PR #1802](https://github.com/bitcoin-core/secp256k1/pull/1802)
- [rust-secp256k1](https://git.rust-bitcoin.org/rust-bitcoin/rust-secp256k1)

## License

This crate is released under [CC0-1.0](LICENSE).
