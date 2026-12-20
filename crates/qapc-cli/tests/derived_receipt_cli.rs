//! End-to-end CLI integration tests for `qapc verify-derived-receipt`.
//!
//! Copyright (c) 2026 Timothy Charles Holborn. All rights reserved.
//! License: Attribution-NonCommercial-NoDerivatives 4.0 International (CC BY-NC-ND 4.0).

use qap_compiler_engine::{seal_derived_cache_receipt, DerivedCacheSealRequest};
use qap_format_core::{
    BurstJobKind, CommonsMaturityTier, HardwareTier, MaturityAttestation, PcPaydownOdrlPolicy,
    QecpKeypair,
};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

struct TempTestDir(PathBuf);

impl TempTestDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "qapc_cli_derived_{tag}_{}_{}",
            std::process::id(),
            seq
        ));
        fs::create_dir_all(&dir).expect("creates RAII temp dir");
        Self(dir)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn qapc_verify_derived_receipt_cli_verifies_valid_and_rejects_tampered_files() {
    let dir = TempTestDir::new("cli");
    let master = dir.join("scene.hmc");
    let artifact = dir.join("proof_h5.exr");
    let receipt = dir.join("proof_h5.receipt.json");
    let keyfile = dir.join("signer.qecp.json");
    let wrong_keyfile = dir.join("wrong.qecp.json");

    fs::write(&master, b"QBDL-REFERENCE-MASTER-CHRONICLE-BYTES").unwrap();
    fs::write(&artifact, b"EXR2-DERIVED-PROOF-CACHE-BYTES").unwrap();

    let kp = QecpKeypair::from_seed_pair([0xA1; 32], [0xA2; 32]).unwrap();
    let wrong_kp = QecpKeypair::from_seed_pair([0xB1; 32], [0xB2; 32]).unwrap();
    let signer_did = "did:q42:person:timothy-holborn";

    fs::write(&keyfile, kp.to_keyfile_json(signer_did).unwrap()).unwrap();
    fs::write(&wrong_keyfile, wrong_kp.to_keyfile_json(signer_did).unwrap()).unwrap();

    seal_derived_cache_receipt(
        &master,
        &artifact,
        &receipt,
        DerivedCacheSealRequest {
            requester_tier: HardwareTier::H0,
            target_tier: HardwareTier::H5,
            job_kind: BurstJobKind::SpectralExrMaster,
            read_only_master_preserved: true,
            maturity: MaturityAttestation {
                maturity_tier: CommonsMaturityTier::M3,
                attested_solely_by_probabilistic_agent: false,
                uses_legacy_hex_color_fallback: false,
            },
            odrl_policy: PcPaydownOdrlPolicy::canonical(),
        },
        &kp,
        signer_did,
    )
    .expect("seals receipt for CLI test");

    let bin = env!("CARGO_BIN_EXE_qapc");

    // 1. Valid receipt + pinned keyfile succeeds.
    let ok = Command::new(bin)
        .args([
            "verify-derived-receipt",
            receipt.to_str().unwrap(),
            "--master",
            master.to_str().unwrap(),
            "--artifact",
            artifact.to_str().unwrap(),
            "--pubkey",
            keyfile.to_str().unwrap(),
        ])
        .output()
        .expect("runs qapc verify-derived-receipt");
    assert!(
        ok.status.success(),
        "expected exit 0, stderr={}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let stdout = String::from_utf8_lossy(&ok.stdout);
    assert!(stdout.contains("VERIFIED DERIVED RECEIPT"));
    assert!(stdout.contains("Ed25519+ML-DSA-87"));
    assert!(stdout.contains("PC-PAYDOWN-1.0"));

    // 2. Wrong pinned keyfile fails closed.
    let wrong_key = Command::new(bin)
        .args([
            "verify-derived-receipt",
            receipt.to_str().unwrap(),
            "--master",
            master.to_str().unwrap(),
            "--artifact",
            artifact.to_str().unwrap(),
            "--pubkey",
            wrong_keyfile.to_str().unwrap(),
        ])
        .output()
        .expect("runs qapc with wrong pubkey");
    assert!(!wrong_key.status.success());

    // 3. Mutated derived artifact fails closed.
    let bad_artifact = dir.join("proof_h5_corrupt.exr");
    fs::write(&bad_artifact, b"EXR2-DERIVED-PROOF-CACHE-BYTEZ").unwrap();
    let corrupt_art = Command::new(bin)
        .args([
            "verify-derived-receipt",
            receipt.to_str().unwrap(),
            "--master",
            master.to_str().unwrap(),
            "--artifact",
            bad_artifact.to_str().unwrap(),
            "--pubkey",
            keyfile.to_str().unwrap(),
        ])
        .output()
        .expect("runs qapc with tampered artifact");
    assert!(!corrupt_art.status.success());

    // 4. Mutated source Master fails closed.
    let bad_master = dir.join("scene_mutated.hmc");
    fs::write(&bad_master, b"QBDL-REFERENCE-MASTER-CHRONICLE-BYTEZ").unwrap();
    let corrupt_master = Command::new(bin)
        .args([
            "verify-derived-receipt",
            receipt.to_str().unwrap(),
            "--master",
            bad_master.to_str().unwrap(),
            "--artifact",
            artifact.to_str().unwrap(),
        ])
        .output()
        .expect("runs qapc with mutated master");
    assert!(!corrupt_master.status.success());
}
