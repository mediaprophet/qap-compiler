//! Hybrid Post-Quantum Cryptographic Signature Engine (`QECP` v1: `Ed25519 + ML-DSA-87` / `ML-DSA-65`).
//!
//! Protects natural-person human agency, moral and material interests of the author, and
//! Sanctuary / Permissive Commons evidentiary integrity with fail-closed dual verification.
//!
//! Copyright (c) 2026 Timothy Charles Holborn. All rights reserved.
//! License: Attribution-NonCommercial-NoDerivatives 4.0 International (CC BY-NC-ND 4.0).

use crate::qecp_envelope::QecpSignatureEnvelope;
use crate::{compute_entry_digest32, hex_decode, hex_encode};
use ed25519_dalek::{Signer as EdSigner, SigningKey, VerifyingKey};
use fips204::traits::{KeyGen, SerDes, Signer as MlDsaSigner};
use fips204::{ml_dsa_65, ml_dsa_87};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const QECP_ENVELOPE_VERSION: u16 = 1;
pub const QECP_CONTEXT: &[u8] = b"QECP-V1";
pub const QECP_WIRE_MAGIC: [u8; 4] = *b"QECP";
pub const QECP_PUBKEY_MAGIC: [u8; 4] = *b"QPK1";

pub const ED25519_PK_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;
pub const ML_DSA_87_PK_LEN: usize = 2592;
pub const ML_DSA_87_SIG_LEN: usize = 4627;
pub const ML_DSA_65_PK_LEN: usize = 1952;
pub const ML_DSA_65_SIG_LEN: usize = 3309;

const _: () = assert!(ml_dsa_87::PK_LEN == ML_DSA_87_PK_LEN);
const _: () = assert!(ml_dsa_87::SIG_LEN == ML_DSA_87_SIG_LEN);
const _: () = assert!(ml_dsa_65::PK_LEN == ML_DSA_65_PK_LEN);
const _: () = assert!(ml_dsa_65::SIG_LEN == ML_DSA_65_SIG_LEN);

/// Cryptographic agility suite selector for QECP hybrid signatures.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum QecpAlgorithm {
    /// Default CNSA 2.0 Level-5 hybrid suite (`Ed25519 + ML-DSA-87`).
    #[default]
    Ed25519MlDsa87,
    /// NIST Level-3 crypto-agility hybrid suite (`Ed25519 + ML-DSA-65`).
    Ed25519MlDsa65,
}

impl QecpAlgorithm {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519MlDsa87 => "Ed25519+ML-DSA-87",
            Self::Ed25519MlDsa65 => "Ed25519+ML-DSA-65",
        }
    }

    pub const fn wire_tag(self) -> u8 {
        match self {
            Self::Ed25519MlDsa87 => 0x01,
            Self::Ed25519MlDsa65 => 0x02,
        }
    }

    pub fn from_wire_tag(tag: u8) -> Result<Self, String> {
        match tag {
            0x01 => Ok(Self::Ed25519MlDsa87),
            0x02 => Ok(Self::Ed25519MlDsa65),
            other => Err(format!("Unsupported QECP algorithm wire tag {other:#04x}")),
        }
    }

    pub fn parse_flag(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ml-dsa-87" | "ed25519+ml-dsa-87" | "ed25519-ml-dsa-87" => Ok(Self::Ed25519MlDsa87),
            "ml-dsa-65" | "ed25519+ml-dsa-65" | "ed25519-ml-dsa-65" => Ok(Self::Ed25519MlDsa65),
            other => Err(format!("Unsupported QECP algorithm '{other}'")),
        }
    }

    pub const fn mldsa_pk_len(self) -> usize {
        match self {
            Self::Ed25519MlDsa87 => ML_DSA_87_PK_LEN,
            Self::Ed25519MlDsa65 => ML_DSA_65_PK_LEN,
        }
    }

    pub const fn mldsa_sig_len(self) -> usize {
        match self {
            Self::Ed25519MlDsa87 => ML_DSA_87_SIG_LEN,
            Self::Ed25519MlDsa65 => ML_DSA_65_SIG_LEN,
        }
    }
}

/// Hybrid QECP public key combining a 32-byte non-weak Ed25519 verifying key with an ML-DSA lattice public key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QecpPublicKey {
    pub algorithm: QecpAlgorithm,
    pub ed25519_public_key: Vec<u8>,
    pub mldsa_public_key: Vec<u8>,
}

impl QecpPublicKey {
    pub fn validate(&self) -> Result<(), String> {
        if self.ed25519_public_key.len() != ED25519_PK_LEN {
            return Err(format!(
                "Invalid Ed25519 public key length: expected {}, got {}",
                ED25519_PK_LEN,
                self.ed25519_public_key.len()
            ));
        }
        if self.mldsa_public_key.len() != self.algorithm.mldsa_pk_len() {
            return Err(format!(
                "Invalid {} public key length: expected {}, got {}",
                self.algorithm.as_str(),
                self.algorithm.mldsa_pk_len(),
                self.mldsa_public_key.len()
            ));
        }
        let ed_arr: [u8; ED25519_PK_LEN] = self
            .ed25519_public_key
            .as_slice()
            .try_into()
            .map_err(|_| "Ed25519 public key slice length error".to_string())?;
        let vk = VerifyingKey::from_bytes(&ed_arr)
            .map_err(|e| format!("Malformed Ed25519 public key: {e}"))?;
        if vk.is_weak() {
            return Err("Rejected weak small-order Ed25519 public key".to_string());
        }
        match self.algorithm {
            QecpAlgorithm::Ed25519MlDsa87 => {
                let arr: [u8; ML_DSA_87_PK_LEN] = self
                    .mldsa_public_key
                    .as_slice()
                    .try_into()
                    .map_err(|_| "ML-DSA-87 public key length mismatch".to_string())?;
                ml_dsa_87::PublicKey::try_from_bytes(arr)
                    .map_err(|e| format!("Malformed ML-DSA-87 public key: {e}"))?;
            }
            QecpAlgorithm::Ed25519MlDsa65 => {
                let arr: [u8; ML_DSA_65_PK_LEN] = self
                    .mldsa_public_key
                    .as_slice()
                    .try_into()
                    .map_err(|_| "ML-DSA-65 public key length mismatch".to_string())?;
                ml_dsa_65::PublicKey::try_from_bytes(arr)
                    .map_err(|e| format!("Malformed ML-DSA-65 public key: {e}"))?;
            }
        }
        Ok(())
    }

    pub fn fingerprint_sha256(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"QECP-PK-FP-V1");
        h.update([self.algorithm.wire_tag()]);
        h.update(&self.ed25519_public_key);
        h.update(&self.mldsa_public_key);
        h.finalize().into()
    }

    pub fn fingerprint_hex(&self) -> String {
        hex_encode(&self.fingerprint_sha256())
    }

    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(5 + self.ed25519_public_key.len() + self.mldsa_public_key.len());
        out.extend_from_slice(&QECP_PUBKEY_MAGIC);
        out.push(self.algorithm.wire_tag());
        out.extend_from_slice(&self.ed25519_public_key);
        out.extend_from_slice(&self.mldsa_public_key);
        out
    }

    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < 5 || bytes[0..4] != QECP_PUBKEY_MAGIC {
            return Err("Invalid QECP public key header magic".to_string());
        }
        let algorithm = QecpAlgorithm::from_wire_tag(bytes[4])?;
        let expected_len = 5 + ED25519_PK_LEN + algorithm.mldsa_pk_len();
        if bytes.len() != expected_len {
            return Err(format!(
                "Invalid QECP public key wire length: expected {expected_len}, got {}",
                bytes.len()
            ));
        }
        let pk = Self {
            algorithm,
            ed25519_public_key: bytes[5..5 + ED25519_PK_LEN].to_vec(),
            mldsa_public_key: bytes[5 + ED25519_PK_LEN..].to_vec(),
        };
        pk.validate()?;
        Ok(pk)
    }

    pub fn to_hex(&self) -> String {
        hex_encode(&self.to_wire_bytes())
    }

    pub fn from_hex(hex_str: &str) -> Result<Self, String> {
        let raw = hex_decode(hex_str)?;
        Self::from_wire_bytes(&raw)
    }
}

enum MldsaPrivateKey {
    MlDsa87(Box<ml_dsa_87::PrivateKey>),
    MlDsa65(Box<ml_dsa_65::PrivateKey>),
}

/// Serializable keyfile record used by `qapc keygen` and `QAPC_SIGNING_KEY_FILE`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QecpKeyfileRecord {
    pub version: u16,
    pub algorithm: QecpAlgorithm,
    pub signer_did: String,
    pub ed25519_seed_hex: String,
    pub mldsa_seed_hex: String,
    pub public_key_hex: String,
    pub fingerprint_sha256_hex: String,
}

/// Hybrid Post-Quantum QECP signing keypair (`Ed25519` + `ML-DSA-87` / `ML-DSA-65`).
pub struct QecpKeypair {
    algorithm: QecpAlgorithm,
    ed25519_seed: [u8; 32],
    mldsa_seed: [u8; 32],
    ed25519_sk: SigningKey,
    mldsa_sk: MldsaPrivateKey,
    public_key: QecpPublicKey,
}

impl QecpKeypair {
    /// Generates a fresh CNSA 2.0 `Ed25519 + ML-DSA-87` keypair from the OS CSPRNG.
    pub fn generate() -> Result<Self, String> {
        Self::generate_for_algorithm(QecpAlgorithm::Ed25519MlDsa87)
    }

    /// Generates a fresh hybrid keypair for `alg` from the OS CSPRNG.
    pub fn generate_for_algorithm(alg: QecpAlgorithm) -> Result<Self, String> {
        let mut ed_seed = [0u8; 32];
        let mut ml_seed = [0u8; 32];
        OsRng
            .try_fill_bytes(&mut ed_seed)
            .map_err(|e| format!("OS CSPRNG failure for Ed25519 seed: {e}"))?;
        OsRng
            .try_fill_bytes(&mut ml_seed)
            .map_err(|e| format!("OS CSPRNG failure for ML-DSA seed: {e}"))?;
        Self::from_seed_pair_for_algorithm(alg, ed_seed, ml_seed)
    }

    /// Deterministically expands a CNSA 2.0 `Ed25519 + ML-DSA-87` keypair from two 32-byte seeds.
    pub fn from_seed_pair(ed25519_seed: [u8; 32], mldsa_seed: [u8; 32]) -> Result<Self, String> {
        Self::from_seed_pair_for_algorithm(
            QecpAlgorithm::Ed25519MlDsa87,
            ed25519_seed,
            mldsa_seed,
        )
    }

    /// Deterministically expands a hybrid keypair for `alg` from two 32-byte seeds.
    pub fn from_seed_pair_for_algorithm(
        alg: QecpAlgorithm,
        ed25519_seed: [u8; 32],
        mldsa_seed: [u8; 32],
    ) -> Result<Self, String> {
        let ed25519_sk = SigningKey::from_bytes(&ed25519_seed);
        let ed_vk = ed25519_sk.verifying_key();
        if ed_vk.is_weak() {
            return Err("Derived Ed25519 verifying key is weak/small-order".to_string());
        }
        let (mldsa_pk_bytes, mldsa_sk) = match alg {
            QecpAlgorithm::Ed25519MlDsa87 => {
                let (pk, sk) = ml_dsa_87::KG::keygen_from_seed(&mldsa_seed);
                (pk.into_bytes().to_vec(), MldsaPrivateKey::MlDsa87(Box::new(sk)))
            }
            QecpAlgorithm::Ed25519MlDsa65 => {
                let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&mldsa_seed);
                (pk.into_bytes().to_vec(), MldsaPrivateKey::MlDsa65(Box::new(sk)))
            }
        };
        let public_key = QecpPublicKey {
            algorithm: alg,
            ed25519_public_key: ed_vk.to_bytes().to_vec(),
            mldsa_public_key: mldsa_pk_bytes,
        };
        Ok(Self {
            algorithm: alg,
            ed25519_seed,
            mldsa_seed,
            ed25519_sk,
            mldsa_sk,
            public_key,
        })
    }

    /// Domain-separated SHA-256 seed derivation for reproducible identity keypairs when explicitly seeded.
    pub fn derive_for_identity(
        domain_context: &str,
        signer_did: &str,
        secret_material: &[u8],
    ) -> Result<Self, String> {
        let mut h_ed = Sha256::new();
        h_ed.update(b"QECP-KDF-ED25519-V1|");
        h_ed.update(domain_context.as_bytes());
        h_ed.update(b"|");
        h_ed.update(signer_did.as_bytes());
        h_ed.update(b"|");
        h_ed.update(secret_material);
        let ed_seed: [u8; 32] = h_ed.finalize().into();

        let mut h_ml = Sha256::new();
        h_ml.update(b"QECP-KDF-MLDSA87-V1|");
        h_ml.update(domain_context.as_bytes());
        h_ml.update(b"|");
        h_ml.update(signer_did.as_bytes());
        h_ml.update(b"|");
        h_ml.update(secret_material);
        let ml_seed: [u8; 32] = h_ml.finalize().into();

        Self::from_seed_pair(ed_seed, ml_seed)
    }

    /// Loads a signing keypair from `QAPC_SIGNING_KEY_FILE` or `QAPC_SIGNING_SEED_HEX` if set,
    /// failing closed on malformed input, or generates an OS CSPRNG keypair otherwise.
    pub fn from_env_or_generate() -> Result<Self, String> {
        if let Ok(key_path) = std::env::var("QAPC_SIGNING_KEY_FILE") {
            if !key_path.trim().is_empty() {
                let json = std::fs::read_to_string(&key_path)
                    .map_err(|e| format!("Failed to read QAPC_SIGNING_KEY_FILE '{key_path}': {e}"))?;
                return Self::from_keyfile_json(&json).map(|(kp, _)| kp);
            }
        }
        if let Ok(seed_hex) = std::env::var("QAPC_SIGNING_SEED_HEX") {
            if !seed_hex.trim().is_empty() {
                let raw = hex_decode(seed_hex.trim())?;
                if raw.len() != 64 {
                    return Err(format!(
                        "QAPC_SIGNING_SEED_HEX must decode to 64 bytes (got {})",
                        raw.len()
                    ));
                }
                let mut ed = [0u8; 32];
                let mut ml = [0u8; 32];
                ed.copy_from_slice(&raw[0..32]);
                ml.copy_from_slice(&raw[32..64]);
                return Self::from_seed_pair(ed, ml);
            }
        }
        Self::generate()
    }

    pub fn to_keyfile_json(&self, signer_did: &str) -> Result<String, String> {
        let rec = QecpKeyfileRecord {
            version: QECP_ENVELOPE_VERSION,
            algorithm: self.algorithm,
            signer_did: signer_did.to_string(),
            ed25519_seed_hex: hex_encode(&self.ed25519_seed),
            mldsa_seed_hex: hex_encode(&self.mldsa_seed),
            public_key_hex: self.public_key.to_hex(),
            fingerprint_sha256_hex: self.fingerprint_hex(),
        };
        serde_json::to_string_pretty(&rec).map_err(|e| e.to_string())
    }

    pub fn from_keyfile_json(json_str: &str) -> Result<(Self, String), String> {
        let rec: QecpKeyfileRecord =
            serde_json::from_str(json_str).map_err(|e| format!("Invalid QECP keyfile JSON: {e}"))?;
        if rec.version != QECP_ENVELOPE_VERSION {
            return Err(format!("Unsupported QECP keyfile version {}", rec.version));
        }
        let ed_vec = hex_decode(&rec.ed25519_seed_hex)?;
        let ml_vec = hex_decode(&rec.mldsa_seed_hex)?;
        let ed_seed: [u8; 32] = ed_vec
            .try_into()
            .map_err(|_| "ed25519_seed_hex must be 32 bytes".to_string())?;
        let ml_seed: [u8; 32] = ml_vec
            .try_into()
            .map_err(|_| "mldsa_seed_hex must be 32 bytes".to_string())?;
        let kp = Self::from_seed_pair_for_algorithm(rec.algorithm, ed_seed, ml_seed)?;
        if kp.public_key.to_hex() != rec.public_key_hex
            || kp.fingerprint_hex() != rec.fingerprint_sha256_hex
        {
            return Err("QECP keyfile public key or fingerprint mismatch (tampered keyfile)".into());
        }
        Ok((kp, rec.signer_did))
    }

    pub fn algorithm(&self) -> QecpAlgorithm {
        self.algorithm
    }

    pub fn public_key(&self) -> &QecpPublicKey {
        &self.public_key
    }

    pub fn fingerprint_sha256(&self) -> [u8; 32] {
        self.public_key.fingerprint_sha256()
    }

    pub fn fingerprint_hex(&self) -> String {
        self.public_key.fingerprint_hex()
    }

    /// Signs `payload` under `domain_label` and `signer_did` using hedged OS CSPRNG ML-DSA + Ed25519.
    pub fn sign(
        &self,
        domain_label: &str,
        signer_did: &str,
        payload: &[u8],
    ) -> Result<QecpSignatureEnvelope, String> {
        self.sign_internal(domain_label, signer_did, payload, None)
    }

    /// Deterministically signs `payload` under `domain_label` and `signer_did` (FIPS 204 `rnd = {0}^32`).
    pub fn sign_deterministic(
        &self,
        domain_label: &str,
        signer_did: &str,
        payload: &[u8],
    ) -> Result<QecpSignatureEnvelope, String> {
        self.sign_internal(domain_label, signer_did, payload, Some(&[0u8; 32]))
    }

    fn sign_internal(
        &self,
        domain_label: &str,
        signer_did: &str,
        payload: &[u8],
        deterministic_seed: Option<&[u8; 32]>,
    ) -> Result<QecpSignatureEnvelope, String> {
        if domain_label.trim().is_empty() || signer_did.trim().is_empty() {
            return Err("QECP signing requires non-empty domain_label and signer_did".to_string());
        }
        let signed_digest_sha256 = compute_entry_digest32(payload);
        let transcript = build_qecp_transcript(
            self.algorithm,
            domain_label,
            signer_did,
            &signed_digest_sha256,
        );
        let ed_sig = self.ed25519_sk.sign(&transcript);
        let mldsa_signature = match (&self.mldsa_sk, deterministic_seed) {
            (MldsaPrivateKey::MlDsa87(sk), Some(seed)) => sk
                .try_sign_with_seed(seed, &transcript, QECP_CONTEXT)
                .map_err(|e| format!("ML-DSA-87 sign error: {e}"))?
                .to_vec(),
            (MldsaPrivateKey::MlDsa87(sk), None) => sk
                .try_sign(&transcript, QECP_CONTEXT)
                .map_err(|e| format!("ML-DSA-87 sign error: {e}"))?
                .to_vec(),
            (MldsaPrivateKey::MlDsa65(sk), Some(seed)) => sk
                .try_sign_with_seed(seed, &transcript, QECP_CONTEXT)
                .map_err(|e| format!("ML-DSA-65 sign error: {e}"))?
                .to_vec(),
            (MldsaPrivateKey::MlDsa65(sk), None) => sk
                .try_sign(&transcript, QECP_CONTEXT)
                .map_err(|e| format!("ML-DSA-65 sign error: {e}"))?
                .to_vec(),
        };

        Ok(QecpSignatureEnvelope {
            version: QECP_ENVELOPE_VERSION,
            algorithm: self.algorithm,
            signer_did: signer_did.to_string(),
            ed25519_public_key: self.public_key.ed25519_public_key.clone(),
            mldsa_public_key: self.public_key.mldsa_public_key.clone(),
            ed25519_signature: ed_sig.to_bytes().to_vec(),
            mldsa_signature,
            signed_digest_sha256,
        })
    }
}

pub(crate) fn build_qecp_transcript(
    alg: QecpAlgorithm,
    domain_label: &str,
    signer_did: &str,
    signed_digest_sha256: &[u8; 32],
) -> Vec<u8> {
    let mut t = Vec::with_capacity(64 + domain_label.len() + signer_did.len());
    t.extend_from_slice(b"QECP-TRANSCRIPT-V1\0");
    t.push(alg.wire_tag());
    t.extend_from_slice(&(domain_label.len() as u32).to_le_bytes());
    t.extend_from_slice(domain_label.as_bytes());
    t.extend_from_slice(&(signer_did.len() as u32).to_le_bytes());
    t.extend_from_slice(signer_did.as_bytes());
    t.extend_from_slice(signed_digest_sha256);
    t
}
