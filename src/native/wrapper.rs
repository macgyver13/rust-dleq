// SPDX-License-Identifier: CC0-1.0

//! Safe Rust wrapper over libsecp256k1 FFI for DLEQ operations.
//!
//! This module provides safe wrappers around the native libsecp256k1 DLEQ
//! implementation, calling the C library functions directly via FFI.

use super::ffi;
use crate::types::{DleqError, DleqProof};
use secp256k1::{PublicKey, Secp256k1, SecretKey};

/// Generate DLEQ proof using native libsecp256k1.
///
/// This function calls the C implementation directly, delegating all
/// cryptographic operations to the native library.
///
/// # Arguments
/// * `_secp` - maintain for compatibility; not used in native implementation
/// * `seckey` - Secret key (scalar a)
/// * `pubkey_b` - Public key B (base point, typically a scan key in silent payments)
/// * `aux_rand` - 32 bytes of auxiliary randomness
/// * `msg` - Optional 32-byte message
///
/// # Returns
/// * `Ok((DleqProof, PublicKey))` - 64-byte proof (e || s) and C = a*B, as
///   returned by `secp256k1_dleq_prove`
/// * `Err(DleqError)` - If proof generation fails
pub fn generate_dleq_proof<C: secp256k1::Signing + secp256k1::Verification>(
    _secp: &Secp256k1<C>,
    seckey: &SecretKey,
    pubkey_b: &PublicKey,
    aux_rand: &[u8; 32],
    msg: Option<&[u8; 32]>,
) -> Result<(DleqProof, PublicKey), DleqError> {
    unsafe {
        // Create a context for the native library
        let ctx = ffi::secp256k1_context_create(
            ffi::SECP256K1_CONTEXT_SIGN | ffi::SECP256K1_CONTEXT_VERIFY,
        );
        if ctx.is_null() {
            return Err(DleqError::TweakFailed);
        }

        // Ensure context is destroyed on exit
        let _ctx_guard = ContextGuard(ctx);

        // Blind the secret-key multiplications by G. A fresh context is not
        // randomized, and the caller's context belongs to rust-secp256k1's own
        // copy of libsecp256k1, so it cannot be used here. The seed hashes the
        // secret key with aux_rand, so it stays secret even when a caller
        // reuses aux_rand or passes zeroes.
        let mut seed = context_seed(seckey, aux_rand);
        let randomized = ffi::secp256k1_context_randomize(ctx, seed.as_ptr());
        secp256k1::ffi::non_secure_erase_impl(&mut seed, [0u8; 32]);
        if randomized != 1 {
            return Err(DleqError::TweakFailed);
        }

        // Convert rust-secp256k1 public keys to FFI format
        let ffi_pubkey_b = pubkey_to_ffi(ctx, pubkey_b)?;

        // Prepare proof structure
        let mut proof = ffi::secp256k1_dleq_proof { data: [0u8; 64] };
        // C = a*B, returned by the C API
        let mut ffi_pubkey_c = ffi::secp256k1_pubkey { data: [0u8; 64] };

        let msg_ptr = msg.map(|msg| msg.as_ptr()).unwrap_or(core::ptr::null());

        // Call native DLEQ proof generation
        let result = ffi::secp256k1_dleq_prove(
            ctx,
            &mut proof,
            &mut ffi_pubkey_c,
            seckey.as_ref().as_ptr(),
            &ffi_pubkey_b,
            aux_rand.as_ptr(),
            msg_ptr,
        );

        if result != 1 {
            return Err(DleqError::InvalidNonce);
        }

        // BIP-374 aborts if the proof does not verify. The C API leaves that to the caller.
        let mut ffi_pubkey_a = ffi::secp256k1_pubkey { data: [0u8; 64] };
        if ffi::secp256k1_ec_pubkey_create(ctx, &mut ffi_pubkey_a, seckey.as_ref().as_ptr()) != 1
            || ffi::secp256k1_dleq_verify(
                ctx,
                &proof,
                &ffi_pubkey_a,
                &ffi_pubkey_b,
                &ffi_pubkey_c,
                msg_ptr,
            ) != 1
        {
            return Err(DleqError::SelfVerificationFailed);
        }

        let c = pubkey_from_ffi(ctx, &ffi_pubkey_c)?;

        // Convert FFI proof to DleqProof
        Ok((DleqProof(proof.data), c))
    }
}

/// Verify DLEQ proof using native libsecp256k1.
///
/// This function calls the C implementation directly.
///
/// # Arguments
/// * `_secp` - maintain for compatibility; not used in native implementation
/// * `proof` - 64-byte DLEQ proof
/// * `pubkey_a` - Public key A = a*G
/// * `pubkey_b` - Public key B (base point, typically a scan key in silent payments)
/// * `pubkey_c` - Public key C = a*B (the ECDH share in silent payments)
/// * `msg` - Optional 32-byte message
///
/// # Returns
/// * `Ok(true)` - Proof is valid
/// * `Ok(false)` - Proof is invalid
/// * `Err(DleqError)` - If verification operation fails
pub fn verify_dleq_proof<C: secp256k1::Verification + secp256k1::Signing>(
    _secp: &Secp256k1<C>,
    proof: &DleqProof,
    pubkey_a: &PublicKey,
    pubkey_b: &PublicKey,
    pubkey_c: &PublicKey,
    msg: Option<&[u8; 32]>,
) -> Result<bool, DleqError> {
    unsafe {
        // Create a context for the native library
        let ctx = ffi::secp256k1_context_create(ffi::SECP256K1_CONTEXT_VERIFY);
        if ctx.is_null() {
            return Err(DleqError::InvalidProof);
        }

        // Ensure context is destroyed on exit
        let _ctx_guard = ContextGuard(ctx);

        // Convert rust-secp256k1 public keys to FFI format
        let ffi_pubkey_a = pubkey_to_ffi(ctx, pubkey_a)?;
        let ffi_pubkey_b = pubkey_to_ffi(ctx, pubkey_b)?;
        let ffi_pubkey_c = pubkey_to_ffi(ctx, pubkey_c)?;

        // Parse proof into FFI format
        let ffi_proof = ffi::secp256k1_dleq_proof { data: proof.0 };

        // Call native DLEQ proof verification
        let result = ffi::secp256k1_dleq_verify(
            ctx,
            &ffi_proof,
            &ffi_pubkey_a,
            &ffi_pubkey_b,
            &ffi_pubkey_c,
            msg.map(|msg| msg.as_ptr()).unwrap_or(core::ptr::null()),
        );

        Ok(result == 1)
    }
}

/// Convert a rust-secp256k1 PublicKey to FFI format.
///
/// # Safety
/// The ctx pointer must be valid and non-null.
unsafe fn pubkey_to_ffi(
    ctx: *const ffi::secp256k1_context,
    pubkey: &PublicKey,
) -> Result<ffi::secp256k1_pubkey, DleqError> {
    let mut ffi_pubkey = ffi::secp256k1_pubkey { data: [0u8; 64] };

    // Serialize the public key to compressed format
    let serialized = pubkey.serialize();

    // Parse into FFI format
    let result =
        ffi::secp256k1_ec_pubkey_parse(ctx, &mut ffi_pubkey, serialized.as_ptr(), serialized.len());

    if result != 1 {
        return Err(DleqError::InvalidProof);
    }

    Ok(ffi_pubkey)
}

/// Convert an FFI public key back to a rust-secp256k1 PublicKey.
///
/// # Safety
/// The ctx pointer must be valid and non-null.
unsafe fn pubkey_from_ffi(
    ctx: *const ffi::secp256k1_context,
    ffi_pubkey: &ffi::secp256k1_pubkey,
) -> Result<PublicKey, DleqError> {
    let mut serialized = [0u8; 33];
    let mut len = serialized.len();
    let result = ffi::secp256k1_ec_pubkey_serialize(
        ctx,
        serialized.as_mut_ptr(),
        &mut len,
        ffi_pubkey,
        ffi::SECP256K1_EC_COMPRESSED,
    );
    if result != 1 || len != serialized.len() {
        return Err(DleqError::TweakFailed);
    }
    PublicKey::from_slice(&serialized).map_err(|_| DleqError::TweakFailed)
}

/// Derives the context randomization seed from the secret key and aux_rand
/// with its own tagged hash, so it shares nothing with the BIP-374 nonce
/// derivation.
fn context_seed(seckey: &SecretKey, aux_rand: &[u8; 32]) -> [u8; 32] {
    use bitcoin_hashes::{sha256, Hash, HashEngine};

    let tag = sha256::Hash::hash(b"rust-dleq/context-seed");
    let mut engine = sha256::Hash::engine();
    engine.input(tag.as_byte_array());
    engine.input(tag.as_byte_array());
    engine.input(&seckey[..]);
    engine.input(aux_rand);
    sha256::Hash::from_engine(engine).to_byte_array()
}

/// RAII guard for secp256k1_context to ensure cleanup.
struct ContextGuard(*mut ffi::secp256k1_context);

impl Drop for ContextGuard {
    fn drop(&mut self) {
        unsafe {
            if !self.0.is_null() {
                ffi::secp256k1_context_destroy(self.0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secp256k1::Secp256k1;

    #[test]
    fn test_ffi_roundtrip() {
        let secp = Secp256k1::new();
        let secret = SecretKey::new(&mut secp256k1::rand::thread_rng());
        let b = PublicKey::from_secret_key(&secp, &secret);
        let aux_rand = [0u8; 32];

        let (proof, c) = generate_dleq_proof(&secp, &secret, &b, &aux_rand, None)
            .expect("proof generation should succeed");

        let a = PublicKey::from_secret_key(&secp, &secret);

        let valid = verify_dleq_proof(&secp, &proof, &a, &b, &c, None)
            .expect("verification should succeed");

        assert!(valid, "proof should be valid");
    }

    #[test]
    fn test_ffi_with_message() {
        let secp = Secp256k1::new();
        let secret = SecretKey::new(&mut secp256k1::rand::thread_rng());
        let b = PublicKey::from_secret_key(&secp, &secret);
        let aux_rand = [1u8; 32];
        let message = [42u8; 32];

        let (proof, c) = generate_dleq_proof(&secp, &secret, &b, &aux_rand, Some(&message))
            .expect("proof generation should succeed");

        let a = PublicKey::from_secret_key(&secp, &secret);

        let valid = verify_dleq_proof(&secp, &proof, &a, &b, &c, Some(&message))
            .expect("verification should succeed");

        assert!(valid, "proof with message should be valid");
    }

    #[test]
    fn test_ffi_invalid_proof() {
        let secp = Secp256k1::new();
        let secret = SecretKey::new(&mut secp256k1::rand::thread_rng());
        let b = PublicKey::from_secret_key(&secp, &secret);

        let a = PublicKey::from_secret_key(&secp, &secret);
        let scalar: secp256k1::Scalar = secret.into();
        let c = b.mul_tweak(&secp, &scalar).expect("tweak should succeed");

        // Create invalid proof
        let invalid_proof = DleqProof([0u8; 64]);

        let valid = verify_dleq_proof(&secp, &invalid_proof, &a, &b, &c, None)
            .expect("verification should succeed");

        assert!(!valid, "invalid proof should not verify");
    }
}
