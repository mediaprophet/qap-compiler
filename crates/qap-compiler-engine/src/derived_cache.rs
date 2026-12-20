//! File-backed QECP (`Ed25519 + ML-DSA-87`) sealing and fail-closed verification for
//! `WP-SOTA-20` read-only burst derived-cache provenance receipts.
//!
//! Copyright (c) 2026 Timothy Charles Holborn. All rights reserved.
//! License: Attribution-NonCommercial-NoDerivatives 4.0 International (CC BY-NC-ND 4.0).

use qap_format_core::{
    compute_entry_digest32, hex_encode, BurstJobKind, DerivedCacheProvenanceClaim,
    DerivedCacheProvenanceReceipt, HardwareTier, MaturityAttestation, PcPaydownOdrlPolicy,
    QecpKeypair, QecpPublicKey, DERIVED_CACHE_RECEIPT_SCHEMA_VERSION,
};
use std::fs;
use std::path::Path;

/// Input parameters for sealing a read-only burst derived-cache provenance receipt on disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerivedCacheSealRequest {
    pub requester_tier: HardwareTier,
    pub target_tier: HardwareTier,
    pub job_kind: BurstJobKind,
    pub read_only_master_preserved: bool,
    pub maturity: MaturityAttestation,
    pub odrl_policy: PcPaydownOdrlPolicy,
}

/// Computes the FIPS 180-4 SHA-256 digest of a non-empty file on disk fail-closed.
pub fn hash_file_sha256(path: &Path) -> Result<[u8; 32], String> {
    let bytes =
        fs::read(path).map_err(|e| format!("Failed to read '{}': {e}", path.display()))?;
    if bytes.is_empty() {
        return Err(format!(
            "File '{}' is empty (0 bytes) and cannot be sealed or verified",
            path.display()
        ));
    }
    Ok(compute_entry_digest32(&bytes))
}

fn digests_equal_ct(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b.iter()).fold(0u8, |acc, (&x, &y)| acc | (x ^ y)) == 0
}

/// Hashes the untouched source Master file and derived artifact file on disk (SHA-256),
/// signs a CNSA 2.0 `Ed25519 + ML-DSA-87` [`DerivedCacheProvenanceReceipt`], writes its
/// JSON representation to `receipt_out_path`, and re-checks the source Master digest.
pub fn seal_derived_cache_receipt(
    source_master_path: &Path,
    derived_artifact_path: &Path,
    receipt_out_path: &Path,
    request: DerivedCacheSealRequest,
    keypair: &QecpKeypair,
    signer_did: &str,
) -> Result<DerivedCacheProvenanceReceipt, String> {
    let source_master_sha256 = hash_file_sha256(source_master_path)?;
    let derived_artifact_sha256 = hash_file_sha256(derived_artifact_path)?;

    let claim = DerivedCacheProvenanceClaim {
        schema_version: DERIVED_CACHE_RECEIPT_SCHEMA_VERSION,
        source_master_sha256,
        derived_artifact_sha256,
        requester_tier: request.requester_tier,
        target_tier: request.target_tier,
        job_kind: request.job_kind,
        read_only_master_preserved: request.read_only_master_preserved,
        maturity: request.maturity,
        odrl_policy: request.odrl_policy,
    };

    let receipt = DerivedCacheProvenanceReceipt::sign(claim, keypair, signer_did)
        .map_err(|e| format!("Derived-cache receipt signing rejected: {e:?}"))?;

    let json = serde_json::to_string_pretty(&receipt)
        .map_err(|e| format!("Failed to serialize derived-cache receipt JSON: {e}"))?;
    if let Some(parent) = receipt_out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "Failed to create directory '{}' for receipt: {e}",
                    parent.display()
                )
            })?;
        }
    }
    fs::write(receipt_out_path, json).map_err(|e| {
        format!(
            "Failed to write derived-cache receipt '{}': {e}",
            receipt_out_path.display()
        )
    })?;

    let post_master_sha256 = hash_file_sha256(source_master_path)?;
    if !digests_equal_ct(&source_master_sha256, &post_master_sha256) {
        return Err(format!(
            "Source Master '{}' changed during receipt sealing (expected {}, got {})",
            source_master_path.display(),
            hex_encode(&source_master_sha256),
            hex_encode(&post_master_sha256),
        ));
    }

    Ok(receipt)
}

/// Verifies a QECP-signed derived-cache receipt JSON file against both the untouched source
/// Master file and the derived artifact file on disk, enforcing `Ed25519 + ML-DSA-87` dual
/// cryptography, optional pinned trusted public key, `M0`–`M3` maturity, and `PC-PAYDOWN-1.0`.
pub fn verify_derived_cache_receipt_file(
    source_master_path: &Path,
    derived_artifact_path: &Path,
    receipt_path: &Path,
    trusted_pk: Option<&QecpPublicKey>,
) -> Result<DerivedCacheProvenanceReceipt, String> {
    let raw_json = fs::read_to_string(receipt_path).map_err(|e| {
        format!(
            "Failed to read derived-cache receipt '{}': {e}",
            receipt_path.display()
        )
    })?;
    let receipt: DerivedCacheProvenanceReceipt = serde_json::from_str(&raw_json).map_err(|e| {
        format!(
            "Malformed derived-cache receipt JSON '{}': {e}",
            receipt_path.display()
        )
    })?;

    let actual_master_sha256 = hash_file_sha256(source_master_path)?;
    let actual_derived_sha256 = hash_file_sha256(derived_artifact_path)?;

    if let Some(pk) = trusted_pk {
        receipt
            .verify_for_master_and_artifact(&actual_master_sha256, &actual_derived_sha256, pk)
            .map_err(|e| format!("Derived-cache receipt verification failed: {e:?}"))?;
    } else {
        if !digests_equal_ct(&receipt.claim.source_master_sha256, &actual_master_sha256) {
            return Err(format!(
                "Source Master SHA-256 mismatch for '{}': receipt={}, disk={}",
                source_master_path.display(),
                hex_encode(&receipt.claim.source_master_sha256),
                hex_encode(&actual_master_sha256),
            ));
        }
        if !digests_equal_ct(&receipt.claim.derived_artifact_sha256, &actual_derived_sha256) {
            return Err(format!(
                "Derived artifact SHA-256 mismatch for '{}': receipt={}, disk={}",
                derived_artifact_path.display(),
                hex_encode(&receipt.claim.derived_artifact_sha256),
                hex_encode(&actual_derived_sha256),
            ));
        }
        receipt
            .verify()
            .map_err(|e| format!("Derived-cache receipt verification failed: {e:?}"))?;
    }

    Ok(receipt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use qap_format_core::CommonsMaturityTier;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempTestDir(PathBuf);

    impl TempTestDir {
        fn new(tag: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "qap_derived_receipt_{tag}_{}_{}",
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

    fn valid_request() -> DerivedCacheSealRequest {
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
        }
    }

    #[test]
    fn seal_and_verify_derived_cache_receipt_files_round_trip_and_fail_closed() {
        let dir = TempTestDir::new("engine");
        let master_path = dir.join("world.hmc");
        let artifact_path = dir.join("proof_h5.exr");
        let receipt_path = dir.join("receipts/proof_h5.receipt.json");

        fs::write(&master_path, b"QBDL-IMMUTABLE-CHRONICLE-MASTER-BYTES").unwrap();
        fs::write(&artifact_path, b"EXR2-DERIVED-SPECTRAL-PROOF-BYTES").unwrap();

        let kp = QecpKeypair::from_seed_pair([0x71; 32], [0x72; 32]).unwrap();
        let wrong_kp = QecpKeypair::from_seed_pair([0x81; 32], [0x82; 32]).unwrap();

        let sealed = seal_derived_cache_receipt(
            &master_path,
            &artifact_path,
            &receipt_path,
            valid_request(),
            &kp,
            "did:q42:person:timothy-holborn",
        )
        .expect("seals valid derived receipt");
        assert!(receipt_path.is_file());

        // Self-contained and pinned-key verification succeed.
        let verified = verify_derived_cache_receipt_file(
            &master_path,
            &artifact_path,
            &receipt_path,
            Some(kp.public_key()),
        )
        .expect("verifies with trusted key");
        assert_eq!(verified, sealed);
        assert!(verify_derived_cache_receipt_file(&master_path, &artifact_path, &receipt_path, None).is_ok());

        // Wrong pinned key fails closed.
        assert!(verify_derived_cache_receipt_file(
            &master_path,
            &artifact_path,
            &receipt_path,
            Some(wrong_kp.public_key()),
        )
        .is_err());

        // 1-byte mutation in derived artifact fails closed.
        let tampered_artifact = dir.join("proof_h5_tampered.exr");
        fs::write(&tampered_artifact, b"EXR2-DERIVED-SPECTRAL-PROOF-BYTEZ").unwrap();
        assert!(verify_derived_cache_receipt_file(
            &master_path,
            &tampered_artifact,
            &receipt_path,
            Some(kp.public_key()),
        )
        .is_err());

        // 1-byte mutation in source Master fails closed.
        let mutated_master = dir.join("world_mutated.hmc");
        fs::write(&mutated_master, b"QBDL-IMMUTABLE-CHRONICLE-MASTER-BYTEZ").unwrap();
        assert!(verify_derived_cache_receipt_file(
            &mutated_master,
            &artifact_path,
            &receipt_path,
            Some(kp.public_key()),
        )
        .is_err());

        // Whitespace-padded policy_id in receipt JSON fails closed.
        let raw_json = fs::read_to_string(&receipt_path).unwrap();
        let padded_receipt = dir.join("padded.receipt.json");
        fs::write(&padded_receipt, raw_json.replace("\"PC-PAYDOWN-1.0\"", "\" PC-PAYDOWN-1.0 \"")).unwrap();
        assert!(verify_derived_cache_receipt_file(
            &master_path,
            &artifact_path,
            &padded_receipt,
            Some(kp.public_key()),
        )
        .is_err());

        // Refuses to seal if read_only_master_preserved == false or M2/M3 maturity violates gate.
        let mut bad_req = valid_request();
        bad_req.read_only_master_preserved = false;
        let denied_path = dir.join("denied.receipt.json");
        assert!(seal_derived_cache_receipt(
            &master_path,
            &artifact_path,
            &denied_path,
            bad_req,
            &kp,
            "did:q42:person:timothy-holborn",
        )
        .is_err());
        assert!(!denied_path.exists());
    }
}
