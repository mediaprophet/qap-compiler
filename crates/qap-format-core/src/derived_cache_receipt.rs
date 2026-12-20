//! QECP-Signed Derived-Cache Provenance Receipt (`WP-SOTA-20` + `WP-SOTA-18`).
//!
//! Binds an untouched source `.hmc` Master SHA-256 digest and a derived burst-render / bake
//! artifact SHA-256 digest together with `H0`–`H6` tier bounds, `M0`–`M3` Commons Maturity
//! attestation rules, and `PC-PAYDOWN-1.0` ODRL licensing invariants under a real hybrid
//! post-quantum QECP (`Ed25519 + ML-DSA-87`) signature.
//!
//! Copyright (c) 2026 Timothy Charles Holborn. All rights reserved.
//! License: Attribution-NonCommercial-NoDerivatives 4.0 International (CC BY-NC-ND 4.0).

use crate::qecp::{QecpAlgorithm, QecpKeypair, QecpPublicKey};
use crate::qecp_envelope::QecpSignatureEnvelope;
use serde::{Deserialize, Serialize};

/// Domain-separation label for QECP-signed derived-cache provenance receipts.
pub const DERIVED_CACHE_RECEIPT_DOMAIN: &str = "QAP-DERIVED-CACHE-RECEIPT-V1";
/// Current wire schema version for [`DerivedCacheProvenanceClaim`].
pub const DERIVED_CACHE_RECEIPT_SCHEMA_VERSION: u16 = 1;
/// Canonical `PC-PAYDOWN-1.0` ODRL policy identifier.
pub const PC_PAYDOWN_POLICY_ID: &str = "PC-PAYDOWN-1.0";

const CANONICAL_CLAIM_PREFIX: &[u8] = b"QAP-DERIVED-CACHE-PROVENANCE-V1\0";

/// Anvil hardware tier (`H0`–`H6`) matching the ecosystem specialization ladder.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum HardwareTier {
    H0 = 0,
    H1 = 1,
    H2 = 2,
    H3 = 3,
    H4 = 4,
    H5 = 5,
    H6 = 6,
}

impl HardwareTier {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Read-only burst offload job class (`WP-SOTA-20`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BurstJobKind {
    ProofRenderH4H5 = 0,
    ProceduralDagBake = 1,
    MeshletCageBake = 2,
    SpectralExrMaster = 3,
}

impl BurstJobKind {
    pub const fn wire_tag(self) -> u8 {
        self as u8
    }

    pub const fn min_target_tier(self) -> HardwareTier {
        match self {
            Self::ProceduralDagBake | Self::MeshletCageBake => HardwareTier::H3,
            Self::ProofRenderH4H5 => HardwareTier::H4,
            Self::SpectralExrMaster => HardwareTier::H5,
        }
    }
}

/// Mandatory Commons Maturity Tier (`M0`–`M3`) aligned with `WP-SOTA-13B` / `WP-SOTA-18`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CommonsMaturityTier {
    M0 = 0,
    M1 = 1,
    M2 = 2,
    M3 = 3,
}

impl CommonsMaturityTier {
    pub const fn wire_tag(self) -> u8 {
        self as u8
    }
}

/// Maturity and spectral-integrity attestation checked fail-closed for `M2`/`M3`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaturityAttestation {
    pub maturity_tier: CommonsMaturityTier,
    pub attested_solely_by_probabilistic_agent: bool,
    pub uses_legacy_hex_color_fallback: bool,
}

impl MaturityAttestation {
    pub fn validate(&self) -> Result<(), DerivedCacheReceiptError> {
        if self.maturity_tier >= CommonsMaturityTier::M2 {
            if self.attested_solely_by_probabilistic_agent {
                return Err(DerivedCacheReceiptError::ProbabilisticAgentOnlyDisallowed {
                    tier: self.maturity_tier,
                });
            }
            if self.uses_legacy_hex_color_fallback {
                return Err(DerivedCacheReceiptError::LegacyHexColorFallbackDisallowed {
                    tier: self.maturity_tier,
                });
            }
        }
        Ok(())
    }
}

/// Permissive Commons `PC-PAYDOWN-1.0` ODRL human-rights licensing flags.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcPaydownOdrlPolicy {
    pub policy_id: String,
    pub free_for_natural_persons: bool,
    pub perpetual_fees_prohibited: bool,
    pub attribution_required: bool,
}

impl PcPaydownOdrlPolicy {
    pub fn canonical() -> Self {
        Self {
            policy_id: PC_PAYDOWN_POLICY_ID.to_string(),
            free_for_natural_persons: true,
            perpetual_fees_prohibited: true,
            attribution_required: true,
        }
    }

    pub fn validate(&self) -> Result<(), DerivedCacheReceiptError> {
        if self.policy_id != PC_PAYDOWN_POLICY_ID
            || !self.free_for_natural_persons
            || !self.perpetual_fees_prohibited
        {
            return Err(DerivedCacheReceiptError::InvalidPcPaydownOdrlPolicy);
        }
        Ok(())
    }
}

/// Fail-closed validation and cryptographic verification errors for [`DerivedCacheProvenanceReceipt`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DerivedCacheReceiptError {
    UnsupportedSchemaVersion(u16),
    MasterMutationDisallowed,
    ZeroMasterDigest,
    ZeroDerivedArtifactDigest,
    TargetTierNotHigherThanRequester { requester: HardwareTier, target: HardwareTier },
    TargetTierInsufficientForJob { target: HardwareTier, required_min: HardwareTier },
    ProbabilisticAgentOnlyDisallowed { tier: CommonsMaturityTier },
    LegacyHexColorFallbackDisallowed { tier: CommonsMaturityTier },
    InvalidPcPaydownOdrlPolicy,
    NonCnsa20Algorithm { actual: QecpAlgorithm },
    MasterDigestMismatch,
    DerivedArtifactDigestMismatch,
    QecpSignatureError(String),
}

/// Deterministic claim signed inside a [`DerivedCacheProvenanceReceipt`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerivedCacheProvenanceClaim {
    pub schema_version: u16,
    pub source_master_sha256: [u8; 32],
    pub derived_artifact_sha256: [u8; 32],
    pub requester_tier: HardwareTier,
    pub target_tier: HardwareTier,
    pub job_kind: BurstJobKind,
    pub read_only_master_preserved: bool,
    pub maturity: MaturityAttestation,
    pub odrl_policy: PcPaydownOdrlPolicy,
}

impl DerivedCacheProvenanceClaim {
    /// Fail-closed policy & invariant validation before signing or verifying.
    pub fn validate(&self) -> Result<(), DerivedCacheReceiptError> {
        if self.schema_version != DERIVED_CACHE_RECEIPT_SCHEMA_VERSION {
            return Err(DerivedCacheReceiptError::UnsupportedSchemaVersion(
                self.schema_version,
            ));
        }
        if !self.read_only_master_preserved {
            return Err(DerivedCacheReceiptError::MasterMutationDisallowed);
        }
        if is_zero_digest(&self.source_master_sha256) {
            return Err(DerivedCacheReceiptError::ZeroMasterDigest);
        }
        if is_zero_digest(&self.derived_artifact_sha256) {
            return Err(DerivedCacheReceiptError::ZeroDerivedArtifactDigest);
        }
        if self.target_tier <= self.requester_tier {
            return Err(DerivedCacheReceiptError::TargetTierNotHigherThanRequester {
                requester: self.requester_tier,
                target: self.target_tier,
            });
        }
        let required_min = self.job_kind.min_target_tier();
        if self.target_tier < required_min {
            return Err(DerivedCacheReceiptError::TargetTierInsufficientForJob {
                target: self.target_tier,
                required_min,
            });
        }
        self.maturity.validate()?;
        self.odrl_policy.validate()?;
        Ok(())
    }

    /// Canonical length-delimited binary encoding signed under QECP (`Ed25519 + ML-DSA-87`).
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let pid = self.odrl_policy.policy_id.as_bytes();
        let mut out = Vec::with_capacity(128 + pid.len());
        out.extend_from_slice(CANONICAL_CLAIM_PREFIX);
        out.extend_from_slice(&self.schema_version.to_le_bytes());
        out.extend_from_slice(&self.source_master_sha256);
        out.extend_from_slice(&self.derived_artifact_sha256);
        out.push(self.requester_tier.as_u8());
        out.push(self.target_tier.as_u8());
        out.push(self.job_kind.wire_tag());
        out.push(u8::from(self.read_only_master_preserved));
        out.push(self.maturity.maturity_tier.wire_tag());
        out.push(u8::from(self.maturity.attested_solely_by_probabilistic_agent));
        out.push(u8::from(self.maturity.uses_legacy_hex_color_fallback));
        out.extend_from_slice(&(pid.len() as u32).to_le_bytes());
        out.extend_from_slice(pid);
        out.push(u8::from(self.odrl_policy.free_for_natural_persons));
        out.push(u8::from(self.odrl_policy.perpetual_fees_prohibited));
        out.push(u8::from(self.odrl_policy.attribution_required));
        out
    }
}

/// Real QECP (`Ed25519 + ML-DSA-87`) signed provenance receipt for read-only burst derived caches.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerivedCacheProvenanceReceipt {
    pub claim: DerivedCacheProvenanceClaim,
    pub qecp_signature: QecpSignatureEnvelope,
}

fn ensure_cnsa20(actual: QecpAlgorithm) -> Result<(), DerivedCacheReceiptError> {
    if actual != QecpAlgorithm::Ed25519MlDsa87 {
        return Err(DerivedCacheReceiptError::NonCnsa20Algorithm { actual });
    }
    Ok(())
}

impl DerivedCacheProvenanceReceipt {
    /// Validates `claim` fail-closed and signs its canonical bytes with CNSA 2.0 `Ed25519 + ML-DSA-87`.
    pub fn sign(
        claim: DerivedCacheProvenanceClaim,
        keypair: &QecpKeypair,
        signer_did: &str,
    ) -> Result<Self, DerivedCacheReceiptError> {
        claim.validate()?;
        ensure_cnsa20(keypair.algorithm())?;
        let canonical = claim.canonical_signing_bytes();
        let qecp_signature = keypair
            .sign(DERIVED_CACHE_RECEIPT_DOMAIN, signer_did, &canonical)
            .map_err(DerivedCacheReceiptError::QecpSignatureError)?;
        Ok(Self { claim, qecp_signature })
    }

    /// Validates claim invariants and verifies both `Ed25519` and `ML-DSA-87` signatures.
    pub fn verify(&self) -> Result<(), DerivedCacheReceiptError> {
        self.claim.validate()?;
        ensure_cnsa20(self.qecp_signature.algorithm)?;
        let canonical = self.claim.canonical_signing_bytes();
        self.qecp_signature
            .verify(DERIVED_CACHE_RECEIPT_DOMAIN, &canonical)
            .map_err(DerivedCacheReceiptError::QecpSignatureError)
    }

    /// Validates claim invariants and verifies both signatures against a pinned trusted key.
    pub fn verify_with_trusted_key(
        &self,
        trusted_pk: &QecpPublicKey,
    ) -> Result<(), DerivedCacheReceiptError> {
        self.claim.validate()?;
        ensure_cnsa20(self.qecp_signature.algorithm)?;
        ensure_cnsa20(trusted_pk.algorithm)?;
        let canonical = self.claim.canonical_signing_bytes();
        self.qecp_signature
            .verify_with_trusted_key(DERIVED_CACHE_RECEIPT_DOMAIN, &canonical, trusted_pk)
            .map_err(DerivedCacheReceiptError::QecpSignatureError)
    }

    /// Full provenance verification binding exact untouched Master & derived artifact digests + pinned key.
    pub fn verify_for_master_and_artifact(
        &self,
        expected_master_sha256: &[u8; 32],
        expected_derived_sha256: &[u8; 32],
        trusted_pk: &QecpPublicKey,
    ) -> Result<(), DerivedCacheReceiptError> {
        if !digests_equal_ct(&self.claim.source_master_sha256, expected_master_sha256) {
            return Err(DerivedCacheReceiptError::MasterDigestMismatch);
        }
        if !digests_equal_ct(&self.claim.derived_artifact_sha256, expected_derived_sha256) {
            return Err(DerivedCacheReceiptError::DerivedArtifactDigestMismatch);
        }
        self.verify_with_trusted_key(trusted_pk)
    }
}

fn is_zero_digest(digest: &[u8; 32]) -> bool {
    digest.iter().fold(0u8, |acc, &b| acc | b) == 0
}

fn digests_equal_ct(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b.iter()).fold(0u8, |acc, (&x, &y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    const MASTER_HASH: [u8; 32] = [0x42; 32];
    const DERIVED_HASH: [u8; 32] = [0x99; 32];
    const SIGNER_DID: &str = "did:q42:person:timothy-holborn";

    fn test_keypair() -> QecpKeypair {
        QecpKeypair::from_seed_pair([0x11; 32], [0x22; 32]).expect("CNSA 2.0 Ed25519+ML-DSA-87")
    }

    fn valid_claim() -> DerivedCacheProvenanceClaim {
        DerivedCacheProvenanceClaim {
            schema_version: DERIVED_CACHE_RECEIPT_SCHEMA_VERSION,
            source_master_sha256: MASTER_HASH,
            derived_artifact_sha256: DERIVED_HASH,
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
    fn qecp_ed25519_mldsa87_round_trip_sign_and_verify() {
        let kp = test_keypair();
        let receipt = DerivedCacheProvenanceReceipt::sign(valid_claim(), &kp, SIGNER_DID)
            .expect("valid receipt must sign");
        assert_eq!(receipt.qecp_signature.algorithm, QecpAlgorithm::Ed25519MlDsa87);
        assert!(receipt.verify().is_ok());
        assert!(receipt.verify_with_trusted_key(kp.public_key()).is_ok());
        assert!(receipt
            .verify_for_master_and_artifact(&MASTER_HASH, &DERIVED_HASH, kp.public_key())
            .is_ok());

        // JSON serialization round-trip preserves dual cryptographic validity.
        let json = serde_json::to_vec(&receipt).expect("serialize receipt");
        let decoded: DerivedCacheProvenanceReceipt =
            serde_json::from_slice(&json).expect("deserialize receipt");
        assert!(decoded.verify_with_trusted_key(kp.public_key()).is_ok());
    }

    #[test]
    fn tampered_digests_and_signatures_fail_closed() {
        let kp = test_keypair();
        let receipt = DerivedCacheProvenanceReceipt::sign(valid_claim(), &kp, SIGNER_DID).unwrap();

        let mut bad_master = receipt.clone();
        bad_master.claim.source_master_sha256[0] ^= 0x01;
        assert!(matches!(bad_master.verify(), Err(DerivedCacheReceiptError::QecpSignatureError(_))));
        assert_eq!(
            bad_master.verify_for_master_and_artifact(&MASTER_HASH, &DERIVED_HASH, kp.public_key()),
            Err(DerivedCacheReceiptError::MasterDigestMismatch)
        );

        let mut bad_derived = receipt.clone();
        bad_derived.claim.derived_artifact_sha256[31] ^= 0x80;
        assert!(matches!(bad_derived.verify(), Err(DerivedCacheReceiptError::QecpSignatureError(_))));
        assert_eq!(
            bad_derived.verify_for_master_and_artifact(&MASTER_HASH, &DERIVED_HASH, kp.public_key()),
            Err(DerivedCacheReceiptError::DerivedArtifactDigestMismatch)
        );

        let mut bad_ed = receipt.clone();
        bad_ed.qecp_signature.ed25519_signature[0] ^= 0xFF;
        assert!(matches!(bad_ed.verify(), Err(DerivedCacheReceiptError::QecpSignatureError(_))));

        let mut bad_mldsa = receipt.clone();
        bad_mldsa.qecp_signature.mldsa_signature[100] ^= 0x01;
        assert!(matches!(bad_mldsa.verify(), Err(DerivedCacheReceiptError::QecpSignatureError(_))));

        let other_kp = QecpKeypair::from_seed_pair([0x33; 32], [0x44; 32]).unwrap();
        assert!(matches!(
            receipt.verify_with_trusted_key(other_kp.public_key()),
            Err(DerivedCacheReceiptError::QecpSignatureError(_))
        ));

        let kp65 = QecpKeypair::from_seed_pair_for_algorithm(
            QecpAlgorithm::Ed25519MlDsa65, [0x55; 32], [0x66; 32],
        ).unwrap();
        assert_eq!(
            DerivedCacheProvenanceReceipt::sign(valid_claim(), &kp65, SIGNER_DID),
            Err(DerivedCacheReceiptError::NonCnsa20Algorithm { actual: QecpAlgorithm::Ed25519MlDsa65 })
        );
    }

    #[test]
    fn mutation_tier_maturity_and_odrl_violations_fail_closed() {
        let kp = test_keypair();
        let assert_err = |mutate: fn(&mut DerivedCacheProvenanceClaim), expected| {
            let mut c = valid_claim();
            mutate(&mut c);
            assert_eq!(DerivedCacheProvenanceReceipt::sign(c, &kp, SIGNER_DID), Err(expected));
        };

        assert_err(|c| c.read_only_master_preserved = false, DerivedCacheReceiptError::MasterMutationDisallowed);
        assert_err(|c| c.source_master_sha256 = [0u8; 32], DerivedCacheReceiptError::ZeroMasterDigest);
        assert_err(|c| c.derived_artifact_sha256 = [0u8; 32], DerivedCacheReceiptError::ZeroDerivedArtifactDigest);
        assert_err(
            |c| { c.requester_tier = HardwareTier::H5; c.target_tier = HardwareTier::H5; },
            DerivedCacheReceiptError::TargetTierNotHigherThanRequester { requester: HardwareTier::H5, target: HardwareTier::H5 },
        );
        assert_err(
            |c| { c.target_tier = HardwareTier::H4; c.job_kind = BurstJobKind::SpectralExrMaster; },
            DerivedCacheReceiptError::TargetTierInsufficientForJob { target: HardwareTier::H4, required_min: HardwareTier::H5 },
        );
        for tier in [CommonsMaturityTier::M2, CommonsMaturityTier::M3] {
            let mut agent_only = valid_claim();
            agent_only.maturity.maturity_tier = tier;
            agent_only.maturity.attested_solely_by_probabilistic_agent = true;
            assert_eq!(
                DerivedCacheProvenanceReceipt::sign(agent_only, &kp, SIGNER_DID),
                Err(DerivedCacheReceiptError::ProbabilisticAgentOnlyDisallowed { tier })
            );
            let mut legacy_hex = valid_claim();
            legacy_hex.maturity.maturity_tier = tier;
            legacy_hex.maturity.uses_legacy_hex_color_fallback = true;
            assert_eq!(
                DerivedCacheProvenanceReceipt::sign(legacy_hex, &kp, SIGNER_DID),
                Err(DerivedCacheReceiptError::LegacyHexColorFallbackDisallowed { tier })
            );
        }
        assert_err(|c| c.odrl_policy.free_for_natural_persons = false, DerivedCacheReceiptError::InvalidPcPaydownOdrlPolicy);
        assert_err(|c| c.odrl_policy.perpetual_fees_prohibited = false, DerivedCacheReceiptError::InvalidPcPaydownOdrlPolicy);
        assert_err(|c| c.odrl_policy.policy_id = "PROPRIETARY".into(), DerivedCacheReceiptError::InvalidPcPaydownOdrlPolicy);
        assert_err(|c| c.odrl_policy.policy_id = " PC-PAYDOWN-1.0 ".into(), DerivedCacheReceiptError::InvalidPcPaydownOdrlPolicy);
    }
}
