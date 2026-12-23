// SPDX-License-Identifier: CC0-1.0

//! # rust-dleq
//!
//! BIP-374 DLEQ (Discrete Log Equality) proof generation and verification.
//!
//! This library provides cryptographic primitives for generating and verifying
//! DLEQ proofs as specified in BIP-374. DLEQ proofs demonstrate that the same
//! discrete logarithm relationship holds across two different bases.
//!
//! The proofs are computed in Rust, with rust-secp256k1 doing the elliptic curve operations.
//!
//! ## Example
//!
//! ```
//! use secp256k1::{rand, PublicKey, Secp256k1, SecretKey};
//! use rust_dleq::{generate_dleq_proof, verify_dleq_proof};
//!
//! let secp = Secp256k1::new();
//!
//! // a: your secret key, A = a*G
//! let seckey = SecretKey::from_slice(&[1u8; 32]).unwrap();
//! let pubkey_a = PublicKey::from_secret_key(&secp, &seckey);
//!
//! // B: the base point, the recipient's scan key in silent payments
//! let pubkey_b = PublicKey::from_secret_key(&secp,
//!     &SecretKey::from_slice(&[2u8; 32]).unwrap());
//!
//! // Fresh randomness for every proof (needs secp256k1's rand-std feature)
//! let aux_rand: [u8; 32] = rand::random();
//!
//! // Generate DLEQ proof, which also returns C = a*B
//! let (proof, pubkey_c) = generate_dleq_proof(&secp, &seckey, &pubkey_b, &aux_rand, None).unwrap();
//!
//! // Verify the proof
//! assert!(verify_dleq_proof(&secp, &proof, &pubkey_a, &pubkey_b, &pubkey_c, None));
//! ```

#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(not(feature = "std"))]
extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

/// Re-export of the `secp256k1` crate this library was built against.
///
/// `secp256k1` types appear in this crate's public API, so a consumer passing in
/// its own `PublicKey` or `SecretKey` must be on the same version. Importing them
/// through this re-export guarantees that:
///
/// ```
/// use rust_dleq::secp256k1::{PublicKey, SecretKey};
/// ```
///
/// A version mismatch is a hard compile error, not a warning.
pub use secp256k1;

mod types;
pub use types::{DleqError, DleqProof, InvalidLengthError};

mod standalone;
pub use standalone::{generate_dleq_proof, verify_dleq_proof};
