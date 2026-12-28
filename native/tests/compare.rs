//! Checks that `rust_dleq` and libsecp256k1's DLEQ module agree: the same proof
//! bytes and C when proving, and the same verdict when verifying.

use rust_dleq::DleqProof;
use secp256k1::rand::rngs::StdRng;
use secp256k1::rand::{Rng, SeedableRng};
use secp256k1::{constants::CURVE_ORDER, PublicKey, Secp256k1, SecretKey};

const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/data/");

const GENERATOR: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

/// Verifies with both implementations and returns the verdict they agree on.
fn verify(
    proof: &DleqProof,
    a: &PublicKey,
    b: &PublicKey,
    c: &PublicKey,
    msg: Option<&[u8; 32]>,
) -> bool {
    let secp = Secp256k1::verification_only();
    let rust = rust_dleq::verify_dleq_proof(&secp, proof, a, b, c, msg);
    let native = rust_dleq_native::verify_dleq_proof(&secp, proof, a, b, c, msg);
    assert_eq!(rust, native, "verdicts differ for {proof:?} {a} {b} {c}");
    rust
}

/// Proves with both implementations and returns the result they agree on.
fn prove(
    a: &SecretKey,
    b: &PublicKey,
    aux_rand: &[u8; 32],
    msg: Option<&[u8; 32]>,
) -> (DleqProof, PublicKey) {
    let secp = Secp256k1::new();
    let rust = rust_dleq::generate_dleq_proof(&secp, a, b, aux_rand, msg).unwrap();
    let native = rust_dleq_native::generate_dleq_proof(&secp, a, b, aux_rand, msg).unwrap();
    assert_eq!(rust, native);
    rust
}

#[test]
fn random_inputs() {
    let secp = Secp256k1::new();
    let mut rng = StdRng::seed_from_u64(374);

    for i in 0..200 {
        let seckey = SecretKey::new(&mut rng);
        let a = PublicKey::from_secret_key(&secp, &seckey);
        let b = PublicKey::from_secret_key(&secp, &SecretKey::new(&mut rng));
        let other = PublicKey::from_secret_key(&secp, &SecretKey::new(&mut rng));
        let msg: [u8; 32] = rng.gen();
        let msg = (i % 2 == 0).then_some(&msg);

        let (proof, c) = prove(&seckey, &b, &rng.gen(), msg);
        assert!(verify(&proof, &a, &b, &c, msg));

        // Each altered input must be rejected.
        let mut flipped = proof;
        flipped.0[rng.gen_range(0..64)] ^= 1 << rng.gen_range(0..8);
        assert!(!verify(&flipped, &a, &b, &c, msg));
        assert!(!verify(&proof, &other, &b, &c, msg));
        assert!(!verify(&proof, &a, &other, &c, msg));
        assert!(!verify(&proof, &a, &b, &other, msg));
        assert!(!verify(&proof, &a, &b, &c, Some(&rng.gen())));
    }
}

#[test]
fn out_of_range_and_infinity() {
    let secp = Secp256k1::new();
    let seckey = SecretKey::from_slice(&[1; 32]).unwrap();
    let a = PublicKey::from_secret_key(&secp, &seckey);
    let b = PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[2; 32]).unwrap());
    let (proof, c) = prove(&seckey, &b, &[3; 32], None);
    let (e, s) = proof.0.split_at(32);

    let mut one = [0; 32];
    one[31] = 1;
    let seckey = seckey.secret_bytes();
    let cases: [(&[u8], &[u8]); 8] = [
        (&[0; 32], &[0; 32]),
        (&[0; 32], s),
        (e, &[0; 32]),
        (&CURVE_ORDER, s),
        (e, &CURVE_ORDER),
        (&[0xff; 32], s),
        (e, &[0xff; 32]),
        // R1 = a*G - A and R2 = a*B - C are both infinity
        (&one, &seckey),
    ];
    for (e, s) in cases {
        let proof = DleqProof::try_from([e, s].concat()).unwrap();
        assert!(!verify(&proof, &a, &b, &c, None));
    }
}

/// The BIP-374 vectors for the standard generator, split into fields.
fn vectors(file: &str) -> Vec<Vec<String>> {
    let csv = std::fs::read_to_string(format!("{VECTORS}{file}")).unwrap();
    let rows: Vec<Vec<String>> = csv
        .lines()
        .skip(1)
        .map(|line| line.split(',').map(str::to_lowercase).collect())
        .filter(|row: &Vec<String>| row[1] == GENERATOR)
        .collect();
    assert!(!rows.is_empty());
    rows
}

fn bytes32(hex: &str) -> [u8; 32] {
    use bitcoin_hashes::hex::FromHex;
    FromHex::from_hex(hex).unwrap()
}

fn message(hex: &str) -> Option<[u8; 32]> {
    (!hex.is_empty()).then(|| bytes32(hex))
}

#[test]
fn bip374_generate_vectors() {
    for row in vectors("test_vectors_generate_proof.csv") {
        if row[6] == "invalid" {
            continue;
        }
        let msg = message(&row[5]);
        let (proof, _) = prove(
            &row[2].parse().unwrap(),
            &row[3].parse().unwrap(),
            &bytes32(&row[4]),
            msg.as_ref(),
        );
        let expected = [bytes32(&row[6][..64]), bytes32(&row[6][64..])].concat();
        assert_eq!(proof.as_ref(), expected, "vector {}", row[0]);
    }
}

#[test]
fn bip374_verify_vectors() {
    for row in vectors("test_vectors_verify_proof.csv") {
        let proof = [bytes32(&row[5][..64]), bytes32(&row[5][64..])].concat();
        let valid = verify(
            &DleqProof::try_from(proof).unwrap(),
            &row[2].parse().unwrap(),
            &row[3].parse().unwrap(),
            &row[4].parse().unwrap(),
            message(&row[6]).as_ref(),
        );
        assert_eq!(valid, row[7].trim() == "true", "vector {}", row[0]);
    }
}
