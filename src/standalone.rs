// SPDX-License-Identifier: CC0-1.0

//! Standalone DLEQ implementation using rust-secp256k1 for EC operations.

use bitcoin_hashes::{sha256, Hash, HashEngine};
use secp256k1::constants::{CURVE_ORDER, GENERATOR_X};
use secp256k1::{PublicKey, Scalar, Secp256k1, SecretKey};

use crate::types::{DleqError, DleqProof};

/// Tagged hash tags for BIP-374.
const DLEQ_TAG_AUX: &str = "BIP0374/aux";
const DLEQ_TAG_NONCE: &str = "BIP0374/nonce";
const DLEQ_TAG_CHALLENGE: &str = "BIP0374/challenge";

/// The standard secp256k1 generator G, in compressed form (its y coordinate is even).
fn generator_point() -> PublicKey {
    let mut serialized = [0u8; 33];
    serialized[0] = 0x02;
    serialized[1..].copy_from_slice(&GENERATOR_X);
    PublicKey::from_slice(&serialized).expect("valid generator")
}

/// Generate a DLEQ proof per BIP-374.
///
/// Proves that log_G(A) = log_B(C), i.e., A = a*G and C = a*B for some secret a.
///
/// # Arguments
///
/// * `secp` - Secp256k1 context with signing and verification capabilities
/// * `seckey` - Secret key (scalar a)
/// * `pubkey_b` - Public key B (base point, typically a scan key in silent payments)
/// * `aux_rand` - 32 bytes of randomness for auxiliary randomization
/// * `msg` - Optional 32-byte message to include in the proof
///
/// # Returns
///
/// Returns the `DleqProof`, a 64-byte proof: e (32 bytes) || s (32 bytes), and
/// C = a*B, which is computed while proving so callers do not need to compute
/// it separately.
///
/// # Errors
///
/// Returns `DleqError` if proof generation fails due to:
/// - Invalid nonce generation
/// - Failed elliptic curve operations
/// - Self-verification failure
///
/// # Example
///
/// ```
/// use secp256k1::{rand, PublicKey, Secp256k1, SecretKey};
/// use rust_dleq::generate_dleq_proof;
///
/// let secp = Secp256k1::new();
/// let seckey = SecretKey::from_slice(&[1u8; 32]).unwrap();
/// let pubkey_b = PublicKey::from_secret_key(&secp,
///     &SecretKey::from_slice(&[2u8; 32]).unwrap());
/// let aux_rand: [u8; 32] = rand::random();
///
/// let (proof, pubkey_c) = generate_dleq_proof(&secp, &seckey, &pubkey_b, &aux_rand, None).unwrap();
/// assert_eq!(proof.as_bytes().len(), 64);
/// ```
pub fn generate_dleq_proof<C: secp256k1::Signing + secp256k1::Verification>(
    secp: &Secp256k1<C>,
    seckey: &SecretKey,
    pubkey_b: &PublicKey,
    aux_rand: &[u8; 32],
    msg: Option<&[u8; 32]>,
) -> Result<(DleqProof, PublicKey), DleqError> {
    let g_point = generator_point();

    // Compute A = a*G and C = a*B
    let a_point = PublicKey::from_secret_key(secp, seckey);
    let c_point = mul_secret(pubkey_b, seckey);

    // Compute t = a XOR H_aux(r)
    let aux_hash = tagged_hash(DLEQ_TAG_AUX, aux_rand);
    let mut a_bytes = seckey.secret_bytes();
    let mut t = xor_bytes(&a_bytes, &aux_hash);

    // Compute nonce: k = H_nonce(t || A || C || m) mod n
    let mut engine = tagged_hash_engine(DLEQ_TAG_NONCE);
    engine.input(&t);
    engine.input(&a_point.serialize());
    engine.input(&c_point.serialize());
    if let Some(msg) = msg {
        engine.input(msg);
    }
    let mut nonce_hash = sha256::Hash::from_engine(engine).to_byte_array();
    let mut k_bytes = reduce_mod_n(&nonce_hash);
    // SecretKey::from_slice checks k in constant time and rejects k = 0.
    let k_key = SecretKey::from_slice(&k_bytes);
    wipe(&mut a_bytes);
    wipe(&mut t);
    wipe(&mut nonce_hash);
    wipe(&mut k_bytes);
    let mut k_key = k_key.map_err(|_| DleqError::InvalidNonce)?;

    // Compute R1 = k*G and R2 = k*B
    let r1 = PublicKey::from_secret_key(secp, &k_key);
    let r2 = mul_secret(pubkey_b, &k_key);

    // Compute challenge e = H_challenge(A, B, C, G, R1, R2, m)
    let e = dleq_challenge(&a_point, pubkey_b, &c_point, &g_point, &r1, &r2, msg);

    // Compute s = k + e*a (mod n), clearing k and e*a on every path out.
    let s_key = seckey.mul_tweak(&e).and_then(|mut ea| {
        let mut ea_scalar = Scalar::from(ea);
        ea.non_secure_erase();
        let s_key = k_key.add_tweak(&ea_scalar);
        ea_scalar.non_secure_erase();
        s_key
    });
    k_key.non_secure_erase();
    let s = Scalar::from(s_key.map_err(|_| DleqError::TweakFailed)?);

    // Construct proof: e || s
    let mut proof_bytes = [0u8; 64];
    proof_bytes[0..32].copy_from_slice(&e.to_be_bytes());
    proof_bytes[32..64].copy_from_slice(&s.to_be_bytes());

    // Verify the proof before returning
    let proof = DleqProof(proof_bytes);
    if !verify_dleq_proof(secp, &proof, &a_point, pubkey_b, &c_point, msg)? {
        return Err(DleqError::SelfVerificationFailed);
    }

    Ok((proof, c_point))
}

/// Verify a DLEQ proof per BIP-374.
///
/// Verifies that log_G(A) = log_B(C).
///
/// # Arguments
///
/// * `secp` - Secp256k1 context with verification and signing capabilities
/// * `proof` - DLEQ proof to verify
/// * `pubkey_a` - Public key A = a*G
/// * `pubkey_b` - Public key B (base point, typically a scan key in silent payments)
/// * `pubkey_c` - Public key C = a*B (the ECDH share in silent payments)
/// * `msg` - Optional 32-byte message
///
/// # Returns
///
/// Returns `Ok(true)` if the proof is valid, `Ok(false)` if invalid, including
/// when e or s is out of range or R1 or R2 is the point at infinity. This
/// matches `secp256k1_dleq_verify` in the native backend.
///
/// # Errors
///
/// Never returns an error. The `Result` keeps the signature identical to the
/// native backend, which can fail to create a context.
///
/// # Example
///
/// ```
/// use secp256k1::{rand, PublicKey, Secp256k1, SecretKey};
/// use rust_dleq::{generate_dleq_proof, verify_dleq_proof};
///
/// let secp = Secp256k1::new();
/// let seckey = SecretKey::from_slice(&[1u8; 32]).unwrap();
/// let pubkey_a = PublicKey::from_secret_key(&secp, &seckey);
/// let pubkey_b = PublicKey::from_secret_key(&secp,
///     &SecretKey::from_slice(&[2u8; 32]).unwrap());
/// let aux_rand: [u8; 32] = rand::random();
///
/// let (proof, pubkey_c) = generate_dleq_proof(&secp, &seckey, &pubkey_b, &aux_rand, None).unwrap();
/// assert!(verify_dleq_proof(&secp, &proof, &pubkey_a, &pubkey_b, &pubkey_c, None).unwrap());
/// ```
pub fn verify_dleq_proof<C: secp256k1::Verification + secp256k1::Signing>(
    secp: &Secp256k1<C>,
    proof: &DleqProof,
    pubkey_a: &PublicKey,
    pubkey_b: &PublicKey,
    pubkey_c: &PublicKey,
    msg: Option<&[u8; 32]>,
) -> Result<bool, DleqError> {
    // Every rejection returns Ok(false), as secp256k1_dleq_verify returns 0,
    // so callers can swap backends without changing how they handle untrusted
    // proofs.
    Ok(verify_proof(secp, proof, pubkey_a, pubkey_b, pubkey_c, msg).unwrap_or(false))
}

/// Verifies a DLEQ proof, returning `None` where any step rejects it.
///
/// A zero e or s is rejected because it cannot be used as a tweak here. The C
/// code would compute with it, but an honest proof has e = 0 or s = 0 only with
/// negligible probability.
fn verify_proof<C: secp256k1::Verification + secp256k1::Signing>(
    secp: &Secp256k1<C>,
    proof: &DleqProof,
    pubkey_a: &PublicKey,
    pubkey_b: &PublicKey,
    pubkey_c: &PublicKey,
    msg: Option<&[u8; 32]>,
) -> Option<bool> {
    // Parse proof: e || s
    let mut e_bytes = [0u8; 32];
    let mut s_bytes = [0u8; 32];
    e_bytes.copy_from_slice(&proof.0[0..32]);
    s_bytes.copy_from_slice(&proof.0[32..64]);

    let e = Scalar::from_be_bytes(e_bytes).ok()?;
    let s = Scalar::from_be_bytes(s_bytes).ok()?;

    let g_point = generator_point();

    // Compute R1 = s*G - e*A
    let s_key = SecretKey::from_slice(&s.to_be_bytes()).ok()?;
    let s_g = PublicKey::from_secret_key(secp, &s_key);
    let e_a = pubkey_a.mul_tweak(secp, &e).ok()?;

    let r1 = s_g.combine(&e_a.negate(secp)).ok()?;

    // Compute R2 = s*B - e*C
    let s_b = pubkey_b.mul_tweak(secp, &s).ok()?;
    let e_c = pubkey_c.mul_tweak(secp, &e).ok()?;

    let r2 = s_b.combine(&e_c.negate(secp)).ok()?;

    // Verify challenge
    let e_prime = dleq_challenge(pubkey_a, pubkey_b, pubkey_c, &g_point, &r1, &r2, msg);

    Some(e == e_prime)
}

/// Computes `scalar * point` in constant time.
///
/// `PublicKey::mul_tweak` runs libsecp256k1's variable-time `ecmult` and must not
/// see a secret scalar. ECDH goes through `ecmult_const` instead.
fn mul_secret(point: &PublicKey, scalar: &SecretKey) -> PublicKey {
    let xy = secp256k1::ecdh::shared_secret_point(point, scalar);
    let mut uncompressed = [0u8; 65];
    uncompressed[0] = 0x04;
    uncompressed[1..].copy_from_slice(&xy);
    // A nonzero scalar times a valid point is never infinity on a prime order group.
    PublicKey::from_slice(&uncompressed).expect("valid point")
}

/// Zeroes secret bytes in place with the volatile write that `SecretKey` and
/// `Scalar` use in `non_secure_erase`, so the compiler cannot drop the clear as
/// a dead store. Copies the compiler made elsewhere are not reached.
fn wipe(bytes: &mut [u8; 32]) {
    secp256k1::ffi::non_secure_erase_impl(bytes, [0u8; 32]);
}

/// Returns a SHA256 engine primed with the BIP-340 tagged hash prefix for `tag`.
fn tagged_hash_engine(tag: &str) -> sha256::HashEngine {
    let tag_hash = sha256::Hash::hash(tag.as_bytes());
    let mut engine = sha256::Hash::engine();
    engine.input(tag_hash.as_byte_array());
    engine.input(tag_hash.as_byte_array());
    engine
}

/// Computes a tagged hash as defined in BIP-340.
fn tagged_hash(tag: &str, data: &[u8]) -> [u8; 32] {
    let mut engine = tagged_hash_engine(tag);
    engine.input(data);
    sha256::Hash::from_engine(engine).to_byte_array()
}

/// XORs two 32-byte arrays.
fn xor_bytes(lhs: &[u8; 32], rhs: &[u8; 32]) -> [u8; 32] {
    let mut result = [0u8; 32];
    for i in 0..32 {
        result[i] = lhs[i] ^ rhs[i];
    }
    result
}

/// Computes DLEQ challenge value.
///
/// e = H_challenge(A || B || C || G || R1 || R2 || m)
fn dleq_challenge(
    a: &PublicKey,
    b: &PublicKey,
    c: &PublicKey,
    g: &PublicKey,
    r1: &PublicKey,
    r2: &PublicKey,
    m: Option<&[u8; 32]>,
) -> Scalar {
    let mut engine = tagged_hash_engine(DLEQ_TAG_CHALLENGE);
    for point in [a, b, c, g, r1, r2] {
        engine.input(&point.serialize());
    }
    if let Some(msg) = m {
        engine.input(msg);
    }
    scalar_from_hash(sha256::Hash::from_engine(engine).to_byte_array())
}

/// Interprets a hash as a big-endian integer reduced mod n.
///
/// BIP-374 reduces the nonce hash mod n. It keeps the challenge hash unreduced,
/// but libsecp256k1 reduces it through `scalar_set_b32`, and this follows
/// libsecp256k1. `Scalar::from_be_bytes` rejects values >= n instead.
fn scalar_from_hash(hash: [u8; 32]) -> Scalar {
    Scalar::from_be_bytes(reduce_mod_n(&hash)).expect("reduced below n")
}

/// Reduces a big-endian 256-bit value mod n in constant time, so it is safe on
/// the secret nonce hash. `Scalar::from_be_bytes` compares byte by byte with an
/// early exit, so it must only see public values.
fn reduce_mod_n(hash: &[u8; 32]) -> [u8; 32] {
    // hash < 2^256 < 2n, so subtracting n at most once is enough.
    let mut reduced = [0u8; 32];
    let mut borrow = 0u16;
    for i in (0..32).rev() {
        let diff = 0x100 + u16::from(hash[i]) - u16::from(CURVE_ORDER[i]) - borrow;
        reduced[i] = diff as u8;
        borrow = 1 - (diff >> 8);
    }
    // A final borrow means hash < n, so keep hash. Select with a mask instead
    // of a branch; black_box hides the mask's value so the compiler is less
    // likely to turn the select back into a branch.
    let keep_hash = core::hint::black_box(0u8.wrapping_sub(borrow as u8));
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = (hash[i] & keep_hash) | (reduced[i] & !keep_hash);
    }
    wipe(&mut reduced);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use secp256k1::Secp256k1;

    #[test]
    fn test_tagged_hash() {
        let data = b"test data";
        let hash = tagged_hash(DLEQ_TAG_AUX, data);
        assert_eq!(hash.len(), 32);
    }

    #[test]
    fn test_scalar_from_hash_reduces_mod_n() {
        let below_n = [0x11u8; 32];
        assert_eq!(scalar_from_hash(below_n).to_be_bytes(), below_n);
        assert_eq!(scalar_from_hash(CURVE_ORDER), Scalar::ZERO);
        assert_eq!(scalar_from_hash(Scalar::MAX.to_be_bytes()), Scalar::MAX);

        // 2^256 - 1 - n
        let mut expected = [0u8; 32];
        expected[15..].copy_from_slice(&[
            0x01, 0x45, 0x51, 0x23, 0x19, 0x50, 0xB7, 0x5F, 0xC4, 0x40, 0x2D, 0xA1, 0x73, 0x2F,
            0xC9, 0xBE, 0xBE,
        ]);
        assert_eq!(scalar_from_hash([0xFFu8; 32]).to_be_bytes(), expected);
    }

    #[test]
    fn test_xor_bytes() {
        let a = [0xFFu8; 32];
        let b = [0xAAu8; 32];
        let result = xor_bytes(&a, &b);
        assert_eq!(result, [0x55u8; 32]);
    }

    #[test]
    fn test_dleq_proof_generation_and_verification() {
        let secp = Secp256k1::new();

        // Generate keypair for party A
        let a = SecretKey::from_slice(&[1u8; 32]).unwrap();
        let a_pub = PublicKey::from_secret_key(&secp, &a);

        // Generate public key for party B
        let b_priv = SecretKey::from_slice(&[2u8; 32]).unwrap();
        let b = PublicKey::from_secret_key(&secp, &b_priv);

        // Generate proof and C = a*B
        let rand_aux = [3u8; 32];
        let (proof, c) = generate_dleq_proof(&secp, &a, &b, &rand_aux, None).unwrap();

        // Verify proof
        assert_eq!(proof.as_bytes().len(), 64);
        assert!(verify_dleq_proof(&secp, &proof, &a_pub, &b, &c, None).unwrap());
    }

    #[test]
    fn test_dleq_proof_with_message() {
        let secp = Secp256k1::new();

        let a = SecretKey::from_slice(&[1u8; 32]).unwrap();
        let a_pub = PublicKey::from_secret_key(&secp, &a);
        let b_priv = SecretKey::from_slice(&[2u8; 32]).unwrap();
        let b = PublicKey::from_secret_key(&secp, &b_priv);

        let message = [0x42u8; 32];
        let rand_aux = [3u8; 32];

        let (proof, c) = generate_dleq_proof(&secp, &a, &b, &rand_aux, Some(&message)).unwrap();

        // Verify with correct message
        assert!(verify_dleq_proof(&secp, &proof, &a_pub, &b, &c, Some(&message)).unwrap());

        // Verify with wrong message should fail
        let wrong_message = [0x43u8; 32];
        assert!(!verify_dleq_proof(&secp, &proof, &a_pub, &b, &c, Some(&wrong_message)).unwrap());
    }

    #[test]
    fn test_dleq_proof_invalid_verification() {
        let secp = Secp256k1::new();

        let a = SecretKey::from_slice(&[1u8; 32]).unwrap();
        let a_pub = PublicKey::from_secret_key(&secp, &a);
        let b_priv = SecretKey::from_slice(&[2u8; 32]).unwrap();
        let b = PublicKey::from_secret_key(&secp, &b_priv);

        let rand_aux = [3u8; 32];
        let (proof, _) = generate_dleq_proof(&secp, &a, &b, &rand_aux, None).unwrap();

        // Verify with wrong C point should fail
        let wrong_c_priv = SecretKey::from_slice(&[99u8; 32]).unwrap();
        let wrong_c = PublicKey::from_secret_key(&secp, &wrong_c_priv);
        assert!(!verify_dleq_proof(&secp, &proof, &a_pub, &b, &wrong_c, None).unwrap());
    }

    #[test]
    fn test_dleq_proof_malformed_returns_false() {
        let secp = Secp256k1::new();

        let a = SecretKey::from_slice(&[1u8; 32]).unwrap();
        let a_pub = PublicKey::from_secret_key(&secp, &a);
        let b_priv = SecretKey::from_slice(&[2u8; 32]).unwrap();
        let b = PublicKey::from_secret_key(&secp, &b_priv);

        let rand_aux = [3u8; 32];
        let (proof, c) = generate_dleq_proof(&secp, &a, &b, &rand_aux, None).unwrap();

        // e = 0 and s = 0, as in the native backend's test_ffi_invalid_proof
        let zero = DleqProof([0u8; 64]);
        assert_eq!(
            verify_dleq_proof(&secp, &zero, &a_pub, &b, &c, None),
            Ok(false)
        );

        // e = n, then s = n (out of range)
        let n = secp256k1::constants::CURVE_ORDER;
        let mut e_is_n = proof.0;
        e_is_n[0..32].copy_from_slice(&n);
        assert_eq!(
            verify_dleq_proof(&secp, &DleqProof(e_is_n), &a_pub, &b, &c, None),
            Ok(false)
        );
        let mut s_is_n = proof.0;
        s_is_n[32..64].copy_from_slice(&n);
        assert_eq!(
            verify_dleq_proof(&secp, &DleqProof(s_is_n), &a_pub, &b, &c, None),
            Ok(false)
        );

        // e = 1, s = a makes R1 = a*G - A and R2 = a*B - C both infinity
        let mut r_infinity = [0u8; 64];
        r_infinity[31] = 1;
        r_infinity[32..64].copy_from_slice(&a.secret_bytes());
        assert_eq!(
            verify_dleq_proof(&secp, &DleqProof(r_infinity), &a_pub, &b, &c, None),
            Ok(false)
        );
    }

    #[test]
    fn test_dleq_proof_roundtrip() {
        let secp = Secp256k1::new();

        let a = SecretKey::from_slice(&[1u8; 32]).unwrap();
        let a_pub = PublicKey::from_secret_key(&secp, &a);
        let b_priv = SecretKey::from_slice(&[2u8; 32]).unwrap();
        let b = PublicKey::from_secret_key(&secp, &b_priv);

        let rand_aux = [3u8; 32];
        let (proof, c) = generate_dleq_proof(&secp, &a, &b, &rand_aux, None).unwrap();

        // Verify the proof verifies correctly
        assert!(verify_dleq_proof(&secp, &proof, &a_pub, &b, &c, None).unwrap());
    }
}
