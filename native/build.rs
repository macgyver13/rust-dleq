// SPDX-License-Identifier: CC0-1.0

//! Compiles the libsecp256k1 checkout named by `SECP256K1_SRC` with the DLEQ
//! module enabled.

use std::env;
use std::path::PathBuf;

fn main() {
    let secp_base = PathBuf::from(env::var("SECP256K1_SRC").expect(
        "set SECP256K1_SRC to the absolute path of a libsecp256k1 checkout with the DLEQ module",
    ));

    // src/ffi.rs targets the PR 1802 API, where secp256k1_dleq_prove
    // also returns C. An older checkout links fine but passes the wrong arguments.
    let header = secp_base.join("include/secp256k1_dleq.h");
    let header_src = std::fs::read_to_string(&header)
        .unwrap_or_else(|e| panic!("cannot read {}: {}", header.display(), e));
    if !header_src.contains("output_pubkey_C") {
        panic!(
            "{} is an older DLEQ API without output_pubkey_C. \
             Update that checkout.",
            secp_base.display()
        );
    }

    // Compile secp256k1.c (single-file compilation includes all modules)
    let mut build = cc::Build::new();
    build
        .file(secp_base.join("src/secp256k1.c"))
        .file(secp_base.join("src/precomputed_ecmult.c"))
        .file(secp_base.join("src/precomputed_ecmult_gen.c"))
        // Enable DLEQ module
        .define("ENABLE_MODULE_DLEQ", None)
        // Include paths
        .include(&secp_base)
        .include(secp_base.join("include"))
        .include(secp_base.join("src"))
        // Optimization and warnings
        .opt_level(3)
        .flag_if_supported("-Wno-unused-function")
        .flag_if_supported("-Wno-unused-parameter");

    // Compile
    build.compile("secp256k1");

    // Tell cargo to recompile if the secp256k1 sources change
    println!("cargo:rerun-if-env-changed=SECP256K1_SRC");
    println!("cargo:rerun-if-changed={}/src", secp_base.display());
    println!("cargo:rerun-if-changed={}/include", secp_base.display());
}
