// SPDX-License-Identifier: CC0-1.0

//! Bindings to the DLEQ module of libsecp256k1 PR #1802.
//!
//! This crate is not published. It exists so that `tests/compare.rs` can check
//! `rust-dleq` against the C implementation. The C symbols are not renamed,
//! so do not link it next to another plain copy of libsecp256k1.

mod ffi;
mod wrapper;

pub use wrapper::{generate_dleq_proof, verify_dleq_proof};
