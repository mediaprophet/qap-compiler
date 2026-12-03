//! Detached Hybrid Post-Quantum QECP Signature Envelope (`Ed25519 + ML-DSA-87` / `ML-DSA-65`)
//! Wire Serialization, CBOR-LD Encoding, and Strict Dual Cryptographic Verification.
//!
//! Copyright (c) 2026 Timothy Charles Holborn. All rights reserved.
//! License: Attribution-NonCommercial-NoDerivatives 4.0 International (CC BY-NC-ND 4.0).

use crate::qecp::{
    build_qecp_transcript, QecpAlgorithm, QecpPublicKey, ED25519_PK_LEN, ED25519_SIG_LEN,
    ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN, ML_DSA_87_PK_LEN, ML_DSA_87_SIG_LEN, QECP_CONTEXT,
    QECP_ENVELOPE_VERSION, QECP_WIRE_MAGIC,
};
use crate::{compute_entry_digest32, hex_decode, hex_encode, CBOR_LD_TAG};
use ed25519_dalek::{Signature as EdSignature, VerifyingKey};
use fips204::traits::{SerDes, Verifier as MlDsaVerifier};
use fips204::{ml_dsa_65, ml_dsa_87};
use serde::{Deserialize, Serialize};

/// Detached hybrid QECP signature envelope (`Ed25519 + ML-DSA-87` or `Ed25519 + ML-DSA-65`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QecpSignatureEnvelope {
    pub version: u16,
    pub algorithm: QecpAlgorithm,
    pub signer_did: String,
    pub ed25519_public_key: Vec<u8>,
    pub mldsa_public_key: Vec<u8>,
    pub ed25519_signature: Vec<u8>,
    pub mldsa_signature: Vec<u8>,
    pub signed_digest_sha256: [u8; 32],
}

impl QecpSignatureEnvelope {
    pub fn public_key(&self) -> QecpPublicKey {
        QecpPublicKey {
            algorithm: self.algorithm,
            ed25519_public_key: self.ed25519_public_key.clone(),
            mldsa_public_key: self.mldsa_public_key.clone(),
        }
    }

    /// Fail-closed cryptographic verification requiring BOTH Ed25519 (`verify_strict`, non-weak key)
    /// AND FIPS 204 ML-DSA lattice verification over `domain_label || sha256(payload)`.
    pub fn verify(&self, domain_label: &str, payload: &[u8]) -> Result<(), String> {
        if self.version != QECP_ENVELOPE_VERSION {
            return Err(format!("Unsupported QECP envelope version {}", self.version));
        }
        if domain_label.trim().is_empty() || self.signer_did.trim().is_empty() {
            return Err("QECP verification requires non-empty domain_label and signer_did".into());
        }
        let actual_digest = compute_entry_digest32(payload);
        let mut diff = 0u8;
        for (a, b) in actual_digest.iter().zip(self.signed_digest_sha256.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err("QECP SHA-256 payload digest mismatch".to_string());
        }
        if self.ed25519_public_key.len() != ED25519_PK_LEN {
            return Err("Invalid Ed25519 public key length in QECP envelope".to_string());
        }
        if self.ed25519_signature.len() != ED25519_SIG_LEN {
            return Err("Invalid Ed25519 signature length in QECP envelope".to_string());
        }
        if self.mldsa_public_key.len() != self.algorithm.mldsa_pk_len() {
            return Err("Invalid ML-DSA public key length in QECP envelope".to_string());
        }
        if self.mldsa_signature.len() != self.algorithm.mldsa_sig_len() {
            return Err("Invalid ML-DSA signature length in QECP envelope".to_string());
        }

        let transcript = build_qecp_transcript(
            self.algorithm,
            domain_label,
            &self.signer_did,
            &self.signed_digest_sha256,
        );

        let ed_pk_arr: [u8; ED25519_PK_LEN] = self
            .ed25519_public_key
            .as_slice()
            .try_into()
            .map_err(|_| "Ed25519 PK array error".to_string())?;
        let ed_vk = VerifyingKey::from_bytes(&ed_pk_arr)
            .map_err(|e| format!("Invalid Ed25519 public key: {e}"))?;
        if ed_vk.is_weak() {
            return Err("Rejected weak small-order Ed25519 public key".to_string());
        }
        let ed_sig_arr: [u8; ED25519_SIG_LEN] = self
            .ed25519_signature
            .as_slice()
            .try_into()
            .map_err(|_| "Ed25519 signature array error".to_string())?;
        let ed_sig = EdSignature::from_bytes(&ed_sig_arr);
        ed_vk
            .verify_strict(&transcript, &ed_sig)
            .map_err(|e| format!("Ed25519 strict signature verification failed: {e}"))?;

        let mldsa_ok = match self.algorithm {
            QecpAlgorithm::Ed25519MlDsa87 => {
                let pk_arr: [u8; ML_DSA_87_PK_LEN] = self
                    .mldsa_public_key
                    .as_slice()
                    .try_into()
                    .map_err(|_| "ML-DSA-87 PK array error".to_string())?;
                let sig_arr: [u8; ML_DSA_87_SIG_LEN] = self
                    .mldsa_signature
                    .as_slice()
                    .try_into()
                    .map_err(|_| "ML-DSA-87 sig array error".to_string())?;
                let pk = ml_dsa_87::PublicKey::try_from_bytes(pk_arr)
                    .map_err(|e| format!("Invalid ML-DSA-87 public key: {e}"))?;
                pk.verify(&transcript, &sig_arr, QECP_CONTEXT)
            }
            QecpAlgorithm::Ed25519MlDsa65 => {
                let pk_arr: [u8; ML_DSA_65_PK_LEN] = self
                    .mldsa_public_key
                    .as_slice()
                    .try_into()
                    .map_err(|_| "ML-DSA-65 PK array error".to_string())?;
                let sig_arr: [u8; ML_DSA_65_SIG_LEN] = self
                    .mldsa_signature
                    .as_slice()
                    .try_into()
                    .map_err(|_| "ML-DSA-65 sig array error".to_string())?;
                let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
                    .map_err(|e| format!("Invalid ML-DSA-65 public key: {e}"))?;
                pk.verify(&transcript, &sig_arr, QECP_CONTEXT)
            }
        };
        if !mldsa_ok {
            return Err(format!(
                "{} lattice signature verification failed",
                self.algorithm.as_str()
            ));
        }
        Ok(())
    }

    pub fn verify_with_trusted_key(
        &self,
        domain_label: &str,
        payload: &[u8],
        trusted_pk: &QecpPublicKey,
    ) -> Result<(), String> {
        trusted_pk.validate()?;
        if self.algorithm != trusted_pk.algorithm
            || self.ed25519_public_key != trusted_pk.ed25519_public_key
            || self.mldsa_public_key != trusted_pk.mldsa_public_key
        {
            return Err("QECP envelope public key does not match pinned trusted key".to_string());
        }
        self.verify(domain_label, payload)
    }

    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let did_bytes = self.signer_did.as_bytes();
        let cap = 4
            + 2
            + 1
            + 2
            + did_bytes.len()
            + 32
            + self.ed25519_public_key.len()
            + self.mldsa_public_key.len()
            + self.ed25519_signature.len()
            + self.mldsa_signature.len();
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(&QECP_WIRE_MAGIC);
        out.extend_from_slice(&self.version.to_le_bytes());
        out.push(self.algorithm.wire_tag());
        out.extend_from_slice(&(did_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(did_bytes);
        out.extend_from_slice(&self.signed_digest_sha256);
        out.extend_from_slice(&self.ed25519_public_key);
        out.extend_from_slice(&self.mldsa_public_key);
        out.extend_from_slice(&self.ed25519_signature);
        out.extend_from_slice(&self.mldsa_signature);
        out
    }

    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < 9 || bytes[0..4] != QECP_WIRE_MAGIC {
            return Err("Invalid QECP wire magic".to_string());
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version != QECP_ENVELOPE_VERSION {
            return Err(format!("Unsupported QECP wire version {version}"));
        }
        let algorithm = QecpAlgorithm::from_wire_tag(bytes[6])?;
        let did_len = u16::from_le_bytes([bytes[7], bytes[8]]) as usize;
        let expected_len = 9
            + did_len
            + 32
            + ED25519_PK_LEN
            + algorithm.mldsa_pk_len()
            + ED25519_SIG_LEN
            + algorithm.mldsa_sig_len();
        if bytes.len() != expected_len {
            return Err(format!(
                "Invalid QECP wire envelope length: expected {expected_len}, got {}",
                bytes.len()
            ));
        }
        let mut cur = 9;
        let signer_did = std::str::from_utf8(&bytes[cur..cur + did_len])
            .map_err(|e| format!("Invalid UTF-8 signer_did in QECP envelope: {e}"))?
            .to_string();
        cur += did_len;
        let signed_digest_sha256: [u8; 32] = bytes[cur..cur + 32].try_into().unwrap();
        cur += 32;
        let ed25519_public_key = bytes[cur..cur + ED25519_PK_LEN].to_vec();
        cur += ED25519_PK_LEN;
        let ml_pk_len = algorithm.mldsa_pk_len();
        let mldsa_public_key = bytes[cur..cur + ml_pk_len].to_vec();
        cur += ml_pk_len;
        let ed25519_signature = bytes[cur..cur + ED25519_SIG_LEN].to_vec();
        cur += ED25519_SIG_LEN;
        let mldsa_signature = bytes[cur..].to_vec();
        Ok(Self {
            version,
            algorithm,
            signer_did,
            ed25519_public_key,
            mldsa_public_key,
            ed25519_signature,
            mldsa_signature,
            signed_digest_sha256,
        })
    }

    pub fn to_cbor_ld_bytes(&self) -> Vec<u8> {
        let wire = self.to_wire_bytes();
        let mut out = Vec::with_capacity(3 + wire.len());
        out.extend_from_slice(&CBOR_LD_TAG);
        out.extend_from_slice(&wire);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > 7 && bytes[0..3] == CBOR_LD_TAG {
            if bytes[3..7] == QECP_WIRE_MAGIC {
                return Self::from_wire_bytes(&bytes[3..]);
            }
            return serde_json::from_slice(&bytes[3..])
                .map_err(|e| format!("Invalid CBOR-LD QECP JSON envelope: {e}"));
        }
        if bytes.len() >= 4 && bytes[0..4] == QECP_WIRE_MAGIC {
            return Self::from_wire_bytes(bytes);
        }
        serde_json::from_slice(bytes).map_err(|e| format!("Invalid QECP envelope bytes: {e}"))
    }

    pub fn to_hex(&self) -> String {
        hex_encode(&self.to_wire_bytes())
    }

    pub fn from_hex(hex_str: &str) -> Result<Self, String> {
        let raw = hex_decode(hex_str)?;
        Self::from_wire_bytes(&raw)
    }
}
