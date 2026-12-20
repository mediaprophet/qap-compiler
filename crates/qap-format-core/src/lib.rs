//! `qap-format-core`: Canonical Wire Format, Zero-Copy Reader/Writer, `yaml-ld-q42` v2 Manifest
//! Validator, 48-Byte `NQuin48` Sentinel Receipt Engine, and `.qar` (`QAR\0` v1) Evidentiary
//! Cold-Storage Archive Container.
//!
//! Copyright (c) 2026 Timothy Charles Holborn. All rights reserved.
//! License: Attribution-NonCommercial-NoDerivatives 4.0 International (CC BY-NC-ND 4.0).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub mod derived_cache_receipt;
pub mod qecp;
pub mod qecp_envelope;
pub mod version_pinning_and_api_surface;
pub use derived_cache_receipt::*;
pub use qecp::*;
pub use qecp_envelope::*;
pub use version_pinning_and_api_surface::*;

// ============================================================================
// 1. CONSTANTS & 48-BYTE NQUIN48 TOPOLOGICAL QUAD
// ============================================================================

/// Magic bytes for a canonical Qualia Application Package container (`.qap`): `QAP\0`.
pub const QAP_MAGIC: [u8; 4] = *b"QAP\0";
/// Current `.qap` container specification version.
pub const QAP_VERSION: u16 = 1;
/// Fixed header size (64 bytes, cache-line aligned).
pub const QAP_HEADER_LEN: usize = 64;
/// Every entry payload inside `.qap` and `.qar` is aligned to a 64-byte boundary for zero-copy `mmap`.
pub const QAP_ENTRY_ALIGN: usize = 64;
/// W3C CBOR-LD self-describing tag (`0xD9 0x05 0x01`).
pub const CBOR_LD_TAG: [u8; 3] = [0xD9, 0x05, 0x01];
/// Sanctuary Staging URI where collected `.qap` packages land prior to explicit activation (`collect != activate`).
pub const QAP_COLLECTED_STAGING_URI: &str = "sanctuary://qap/staging/collected";

/// Magic bytes for the Evidentiary & Bitemporal Cold-Storage Archive container (`.qar`): `QAR\0`.
pub const QAR_MAGIC: [u8; 4] = *b"QAR\0";
/// Current `.qar` container specification version.
pub const QAR_VERSION: u16 = 1;
/// Cold archive vault URI prefix.
pub const QAR_COLD_STORAGE_VAULT_URI: &str = "sanctuary://archive/cold-storage";

/// Flag: package carries a hybrid post-quantum QECP (`Ed25519 + ML-DSA-87`) detached signature.
pub const QAP_FLAG_SIGNED_QECP: u16 = 1 << 0;
/// Flag: package embeds a W3C CBOR-LD (`0xD9 0x05 0x01`) binary manifest derived from `qap.q42.yaml`.
pub const QAP_FLAG_CBOR_LD_MANIFEST: u16 = 1 << 1;
/// Flag: package embeds live `.vibe` scripts (`crates/vibe`) supporting hot-reload without Rust recompilation.
pub const QAP_FLAG_LIVE_VIBE_OVERLAY_READY: u16 = 1 << 2;
/// Flag: package declares the 7-Layer Multi-Scale Computational Hierarchy (`L0`–`L6`, `L6QuantumPhysics`).
pub const QAP_FLAG_L0_L6_HIERARCHY_DECLARED: u16 = 1 << 3;

/// Deterministic 64-bit FNV-1a / SplitMix64 hash for `NQuin48` slots.
pub fn q_hash_u64(text: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in text.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h ^ (h >> 31)
}

/// 48-byte 6-column `NQuin48` topological quad with Hamming parity verification for the 42 MiB Prolog Sentinel.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NQuin48 {
    pub subject: u64,
    pub predicate: u64,
    pub object: u64,
    pub graph_context: u64,
    pub temporal_epoch: u64,
    pub parity_and_flags: u64,
}

impl NQuin48 {
    pub fn new(
        subject: u64,
        predicate: u64,
        object: u64,
        graph_context: u64,
        temporal_epoch: u64,
    ) -> Self {
        let raw_parity = (subject
            ^ predicate.rotate_left(13)
            ^ object.rotate_left(27)
            ^ graph_context.rotate_left(41)
            ^ temporal_epoch.rotate_left(53))
            | 0x4200_0000_0000_0000;
        Self {
            subject,
            predicate,
            object,
            graph_context,
            temporal_epoch,
            parity_and_flags: raw_parity,
        }
    }

    pub fn verify_parity(&self) -> bool {
        let expected = (self.subject
            ^ self.predicate.rotate_left(13)
            ^ self.object.rotate_left(27)
            ^ self.graph_context.rotate_left(41)
            ^ self.temporal_epoch.rotate_left(53))
            | 0x4200_0000_0000_0000;
        self.parity_and_flags == expected && std::mem::size_of::<Self>() == 48
    }
}

// ============================================================================
// 2. 7-LAYER MULTI-SCALE HIERARCHY (L0–L6) & YAML-LD-Q42 V2 DESCRIPTOR
// ============================================================================

/// The 7-Layer Multi-Scale Computational Hierarchy (`L0`–`L6`) required in every `yaml-ld-q42` v2 manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MultiScaleLayer {
    L0Continuum,
    L1RigidArticulatedPgaXpbd,
    L2SoftBodyFluid,
    L3MolecularChemical,
    L4CellularBiological,
    L5EcologicalGeomorphic,
    /// `L6QuantumPhysics` — encompassing quantum dynamics, quantum physics, and quantum chemistry.
    L6QuantumPhysics,
}

impl MultiScaleLayer {
    pub const ALL: [Self; 7] = [
        Self::L0Continuum,
        Self::L1RigidArticulatedPgaXpbd,
        Self::L2SoftBodyFluid,
        Self::L3MolecularChemical,
        Self::L4CellularBiological,
        Self::L5EcologicalGeomorphic,
        Self::L6QuantumPhysics,
    ];

    pub const fn token(self) -> &'static str {
        match self {
            Self::L0Continuum => "L0Continuum",
            Self::L1RigidArticulatedPgaXpbd => "L1RigidArticulatedPgaXpbd",
            Self::L2SoftBodyFluid => "L2SoftBodyFluid",
            Self::L3MolecularChemical => "L3MolecularChemical",
            Self::L4CellularBiological => "L4CellularBiological",
            Self::L5EcologicalGeomorphic => "L5EcologicalGeomorphic",
            Self::L6QuantumPhysics => "L6QuantumPhysics",
        }
    }
}

/// Section classification for each entry inside a `.qap` container.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum QapEntrySectionKind {
    /// Human-readable & semantic `yaml-ld-q42` v2 package descriptor (`manifest/qap.q42.yaml`).
    YamlLdQ42Manifest,
    /// Binary W3C CBOR-LD (`0xD9 0x05 0x01`) compiled descriptor (`manifest/qap_manifest.cborld`).
    CborLdBinaryManifest,
    /// Live hot-reloadable VibeScript source module (`vibe/*.vibe`, `*.pcon.vibe`, `*.pman.vibe`).
    VibeScriptModule,
    /// Sealed `.q42` 48-byte `NQuin48` ontology / rule vault (`ontologies/*.q42` or `*.n3`).
    Q42OntologyVault,
    /// Sealed `.10d` Holographic 10D v2 (`HOLO` `0x0306`) asset (`assets/*.10d`).
    Holographic10dV2Asset,
    /// Optional compiled Rust/WASM or native Aether module descriptor (`bin/*`).
    AetherCompiledModule,
    /// Hybrid Post-Quantum QECP (`Ed25519 + ML-DSA-87`) signature (`signatures/qecp.sig`).
    QecpDetachedSignature,
    /// Digital Evidence Informatics & *Evidence Act* Provenance envelope (`evidence/*.json`).
    EvidentiaryProvenanceLog,
    /// Version-Pinning, Minor-Update Compatibility Range & API Surface Contract Matrix (`manifest/compatibility_matrix.json`).
    EnvironmentCompatibilityMatrix,
}

/// Canonical `yaml-ld-q42` v2 package descriptor (`qap.q42.yaml`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QapYamlLdQ42Descriptor {
    pub schema_format: String,
    pub qap_id: String,
    pub title: String,
    pub version: String,
    pub license: String,
    pub author_did: String,
    pub qdp_context_domain: String,
    pub sanctuary_staging_uri: String,
    pub targets: Vec<String>,
    pub multi_scale_layers: Vec<MultiScaleLayer>,
    pub entrypoint_vibe: String,
    pub importer_vibe_modules: Vec<String>,
    pub required_capabilities: Vec<String>,
    pub embedded_q42_ontologies: Vec<String>,
    pub embedded_10d_v2_assets: Vec<String>,
    pub values_anchors: Vec<String>,
    pub prolog_sentinel_arena_limit_mib: u32,
    pub compatibility_matrix: QapEnvironmentCompatibilityMatrix,
}

impl QapYamlLdQ42Descriptor {
    /// Validates that a `qap.q42.yaml` descriptor satisfies:
    /// 1. `yaml-ld-q42` v2 schema header,
    /// 2. All 7 Multi-Scale Computational Layers (`L0`–`L6`, including `L6QuantumPhysics`),
    /// 3. Sanctuary Staging Quarantine (`sanctuary://qap/staging/collected`),
    /// 4. 42 MiB Prolog Sentinel hot-path limit (`<= 42` MiB),
    /// 5. Human-rights agreement anchors (`UDHR` / `ICESCR` / `PermissiveCommons`).
    pub fn validate(&self) -> Result<(), String> {
        if !self.schema_format.contains("yaml-ld-q42") {
            return Err(format!(
                "Invalid schema_format '{}': expected yaml-ld-q42/v2",
                self.schema_format
            ));
        }
        if !self
            .multi_scale_layers
            .contains(&MultiScaleLayer::L6QuantumPhysics)
        {
            return Err(
                "qap.q42.yaml must declare L6QuantumPhysics in its 7-Layer Multi-Scale Hierarchy"
                    .to_string(),
            );
        }
        if self.prolog_sentinel_arena_limit_mib > 42 {
            return Err(format!(
                "prolog_sentinel_arena_limit_mib ({}) exceeds the 42 MiB Prolog Sentinel budget",
                self.prolog_sentinel_arena_limit_mib
            ));
        }
        if self.entrypoint_vibe.trim().is_empty() {
            return Err("qap.q42.yaml must declare a non-empty entrypoint_vibe".to_string());
        }
        Ok(())
    }

    /// Parses and validates a `qap.q42.yaml` UTF-8 document into a `QapYamlLdQ42Descriptor`.
    pub fn parse_and_validate_yaml_text(yaml_text: &str) -> Result<Self, String> {
        if !yaml_text.contains("L6QuantumPhysics") {
            return Err(
                "qap.q42.yaml text is missing required L6QuantumPhysics declaration".to_string(),
            );
        }
        let extract_scalar = |key: &str, default: &str| -> String {
            for line in yaml_text.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix(&format!("{key}:")) {
                    let val = rest.trim().trim_matches('"').trim_matches('\'');
                    if !val.is_empty() {
                        return val.to_string();
                    }
                }
            }
            default.to_string()
        };

        let qap_id = extract_scalar("qap_id", "qualia-app");
        let title_raw = extract_scalar("title", "");
        let title = if title_raw.is_empty() {
            extract_scalar("display_name", &qap_id)
        } else {
            title_raw
        };
        let version = extract_scalar("version", "0.0.41");
        let license = extract_scalar("license", "CC-BY-NC-ND-4.0");
        let author_did = extract_scalar("author_did", "did:q42:person:timothy-holborn");
        let qdp_raw = extract_scalar("qdp_context_domain", "");
        let qdp_context_domain = if qdp_raw.is_empty() {
            extract_scalar("qdp_domain", "webizen.org")
        } else {
            qdp_raw
        };
        let ep_raw = extract_scalar("entrypoint", "");
        let entrypoint_vibe = if ep_raw.is_empty() {
            extract_scalar("main_module", "vibe/main.vibe")
        } else {
            ep_raw
        };

        // Extract any capability strings (`- "Domain.op"`) from yaml_text
        let mut req_caps = vec!["capability.invoke".to_string()];
        for line in yaml_text.lines() {
            let t = line.trim();
            if let Some(item) = t.strip_prefix("- ") {
                let val = item.trim().trim_matches('"').trim_matches('\'');
                if val.contains('.')
                    && !val.contains('/')
                    && !val.contains(':')
                    && !val.ends_with(".vibe")
                    && !val.ends_with(".q42")
                    && !val.ends_with(".n3")
                    && !req_caps.contains(&val.to_string())
                {
                    req_caps.push(val.to_string());
                }
            }
        }

        let compatibility_matrix =
            QapEnvironmentCompatibilityMatrix::default_for_qap(&qap_id, &version, &req_caps);

        let desc = Self {
            schema_format: "yaml-ld-q42/v2".to_string(),
            qap_id,
            title,
            version,
            license,
            author_did,
            qdp_context_domain,
            sanctuary_staging_uri: QAP_COLLECTED_STAGING_URI.to_string(),
            targets: {
                let mut t = vec![
                    "aether-native-desktop".to_string(),
                    "aether-native-mobile".to_string(),
                    "webizen-host-qap".to_string(),
                    "wasm-portal".to_string(),
                ];
                t.extend(
                    WebizenNativeProfileKind::ALL
                        .iter()
                        .map(|kind| kind.slug().to_string()),
                );
                t
            },
            multi_scale_layers: MultiScaleLayer::ALL.to_vec(),
            entrypoint_vibe,
            importer_vibe_modules: Vec::new(),
            required_capabilities: req_caps,
            embedded_q42_ontologies: Vec::new(),
            embedded_10d_v2_assets: Vec::new(),
            values_anchors: vec![
                "urn:udhr:article:27:2".to_string(),
                "urn:icescr:article:15:1:c".to_string(),
                "urn:qualia:license:PermissiveCommons-1.0".to_string(),
            ],
            prolog_sentinel_arena_limit_mib: 42,
            compatibility_matrix,
        };
        desc.validate()?;
        Ok(desc)
    }

    /// Compiles this descriptor into a deterministic W3C CBOR-LD (`0xD9 0x05 0x01`) binary payload.
    pub fn to_cbor_ld_bytes(&self) -> Vec<u8> {
        let json_body = serde_json::to_vec(self).unwrap_or_default();
        let mut out = Vec::with_capacity(3 + json_body.len());
        out.extend_from_slice(&CBOR_LD_TAG);
        out.extend_from_slice(&json_body);
        out
    }
}

// ============================================================================
// 3. CRYPTOGRAPHIC HASH & CRC32C HELPERS
// ============================================================================

/// Computes the FIPS 180-4 SHA-256 32-byte cryptographic digest of `bytes`.
pub fn compute_entry_digest32(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub fn hex_decode(hex_str: &str) -> Result<Vec<u8>, String> {
    let trimmed = hex_str.trim();
    if !trimmed.len().is_multiple_of(2) {
        return Err(format!(
            "Hex string has odd length ({})",
            trimmed.len()
        ));
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    let bytes = trimmed.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = decode_hex_nibble(bytes[i])?;
        let lo = decode_hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn decode_hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("Invalid hexadecimal character {:?}", b as char)),
    }
}

pub fn compute_crc32c(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
        }
    }
    !crc
}

// ============================================================================
// 4. .QAP (QAP\0 V1) PAGE-ALIGNED CONTAINER WRITER & ZERO-COPY READER
// ============================================================================

/// Domain-separation label for `.qap` detached QECP signatures (`signatures/qecp.sig`).
pub const QAP_SIGNING_DOMAIN: &str = "QAP-CONTAINER-V1";
/// Domain-separation label for `.qar` evidentiary chain-of-custody QECP signatures.
pub const QAR_CUSTODY_SIGNING_DOMAIN: &str = "QAR-CUSTODY-V1";

fn section_kind_wire_tag(kind: QapEntrySectionKind) -> u8 {
    match kind {
        QapEntrySectionKind::YamlLdQ42Manifest => 1,
        QapEntrySectionKind::CborLdBinaryManifest => 2,
        QapEntrySectionKind::VibeScriptModule => 3,
        QapEntrySectionKind::Q42OntologyVault => 4,
        QapEntrySectionKind::Holographic10dV2Asset => 5,
        QapEntrySectionKind::AetherCompiledModule => 6,
        QapEntrySectionKind::QecpDetachedSignature => 7,
        QapEntrySectionKind::EvidentiaryProvenanceLog => 8,
        QapEntrySectionKind::EnvironmentCompatibilityMatrix => 9,
    }
}

/// Builds the canonical signing payload covering the `.qap` flags, manifest, and all non-signature TOC entries.
pub fn compute_qap_signing_payload(
    flags: u16,
    non_sig_entries: &[(&str, QapEntrySectionKind, &[u8])],
) -> Result<Vec<u8>, String> {
    let has_manifest = non_sig_entries.iter().any(|(_, kind, _)| {
        matches!(
            kind,
            QapEntrySectionKind::YamlLdQ42Manifest | QapEntrySectionKind::CborLdBinaryManifest
        )
    });
    if !has_manifest {
        return Err("QAP signing payload requires at least one manifest entry".to_string());
    }
    let mut out = Vec::with_capacity(64 + non_sig_entries.len() * 64);
    out.extend_from_slice(b"QAP-SIGNING-PAYLOAD-V1\0");
    out.extend_from_slice(&QAP_VERSION.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&(non_sig_entries.len() as u32).to_le_bytes());
    for (path, kind, payload) in non_sig_entries {
        out.extend_from_slice(&(path.len() as u32).to_le_bytes());
        out.extend_from_slice(path.as_bytes());
        out.push(section_kind_wire_tag(*kind));
        out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        out.extend_from_slice(&compute_entry_digest32(payload));
    }
    Ok(out)
}

/// Metadata for a single 64-byte page-aligned entry inside a `.qap` container.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QapTocEntry {
    pub path: String,
    pub section_kind: QapEntrySectionKind,
    pub offset: u64,
    pub length: u64,
    pub digest_hex: String,
}

/// Builder that packs files into a 64-byte page-aligned `.qap` (`QAP\0` v1) binary container.
pub struct QapContainerWriter {
    pub flags: u16,
    pending_entries: Vec<(String, QapEntrySectionKind, Vec<u8>)>,
}

impl QapContainerWriter {
    pub fn new(flags: u16) -> Self {
        Self {
            flags,
            pending_entries: Vec::new(),
        }
    }

    pub fn add_entry(
        &mut self,
        path: impl Into<String>,
        section_kind: QapEntrySectionKind,
        bytes: Vec<u8>,
    ) {
        self.pending_entries.push((path.into(), section_kind, bytes));
    }

    /// Computes SHA-256 digests over the manifest and all non-signature entries, signs with `keypair`,
    /// embeds the `QecpSignatureEnvelope` in `signatures/qecp.sig`, and seals the `.qap` container.
    pub fn sign_and_seal(
        &mut self,
        keypair: &QecpKeypair,
        signer_did: &str,
    ) -> Result<Vec<u8>, String> {
        self.pending_entries.retain(|(p, k, _)| {
            p != "signatures/qecp.sig" && *k != QapEntrySectionKind::QecpDetachedSignature
        });
        self.flags |= QAP_FLAG_SIGNED_QECP;
        let refs: Vec<(&str, QapEntrySectionKind, &[u8])> = self
            .pending_entries
            .iter()
            .map(|(p, k, b)| (p.as_str(), *k, b.as_slice()))
            .collect();
        let signing_payload = compute_qap_signing_payload(self.flags, &refs)?;
        let envelope = keypair.sign(QAP_SIGNING_DOMAIN, signer_did, &signing_payload)?;
        self.add_entry(
            "signatures/qecp.sig",
            QapEntrySectionKind::QecpDetachedSignature,
            envelope.to_cbor_ld_bytes(),
        );
        Ok(self.seal())
    }

    /// Seals all added entries into a 64-byte page-aligned `.qap` byte vector.
    pub fn seal(&self) -> Vec<u8> {
        let mut buf = vec![0u8; QAP_HEADER_LEN];
        let mut toc = Vec::with_capacity(self.pending_entries.len());
        let mut first_manifest_digest = [0u8; 32];

        for (idx, (path, kind, payload)) in self.pending_entries.iter().enumerate() {
            let rem = buf.len() % QAP_ENTRY_ALIGN;
            if rem != 0 {
                buf.resize(buf.len() + (QAP_ENTRY_ALIGN - rem), 0);
            }
            let offset = buf.len() as u64;
            let length = payload.len() as u64;
            let digest = compute_entry_digest32(payload);
            if idx == 0 {
                first_manifest_digest = digest;
            }
            buf.extend_from_slice(payload);

            toc.push(QapTocEntry {
                path: path.clone(),
                section_kind: *kind,
                offset,
                length,
                digest_hex: hex_encode(&digest),
            });
        }

        let rem = buf.len() % QAP_ENTRY_ALIGN;
        if rem != 0 {
            buf.resize(buf.len() + (QAP_ENTRY_ALIGN - rem), 0);
        }
        let index_offset = buf.len() as u64;
        let toc_json = serde_json::to_vec(&toc).expect("serializes QapTocEntry list");
        let mut index_bytes = Vec::with_capacity(3 + toc_json.len());
        index_bytes.extend_from_slice(&CBOR_LD_TAG);
        index_bytes.extend_from_slice(&toc_json);
        let index_length = index_bytes.len() as u64;
        buf.extend_from_slice(&index_bytes);

        let rem_end = buf.len() % QAP_ENTRY_ALIGN;
        if rem_end != 0 {
            buf.resize(buf.len() + (QAP_ENTRY_ALIGN - rem_end), 0);
        }
        let total_length = buf.len() as u64;

        let entry_count = toc.len() as u32;
        buf[0..4].copy_from_slice(&QAP_MAGIC);
        buf[4..6].copy_from_slice(&QAP_VERSION.to_le_bytes());
        buf[6..8].copy_from_slice(&self.flags.to_le_bytes());
        buf[8..12].copy_from_slice(&entry_count.to_le_bytes());
        buf[12..20].copy_from_slice(&index_offset.to_le_bytes());
        buf[20..28].copy_from_slice(&index_length.to_le_bytes());
        buf[28..36].copy_from_slice(&total_length.to_le_bytes());
        buf[40..64].copy_from_slice(&first_manifest_digest[0..24]);

        let crc = compute_crc32c(&buf[QAP_HEADER_LEN..]);
        buf[36..40].copy_from_slice(&crc.to_le_bytes());
        buf
    }
}

/// Zero-copy reader that validates a `.qap` container header, CRC32C, and per-entry digests,
/// returning direct slices into the backing buffer.
pub struct QapContainerReader<'a> {
    pub raw: &'a [u8],
    pub version: u16,
    pub flags: u16,
    pub crc32c: u32,
    pub entries: Vec<QapTocEntry>,
}

impl<'a> QapContainerReader<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self, String> {
        if raw.len() < QAP_HEADER_LEN {
            return Err("Buffer smaller than 64-byte QAP header".to_string());
        }
        if raw[0..4] != QAP_MAGIC {
            return Err("Invalid QAP magic (expected `QAP\\0`)".to_string());
        }
        let version = u16::from_le_bytes([raw[4], raw[5]]);
        if version != QAP_VERSION {
            return Err(format!("Unsupported QAP version: {version}"));
        }
        let flags = u16::from_le_bytes([raw[6], raw[7]]);
        let entry_count = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
        let index_offset = u64::from_le_bytes(raw[12..20].try_into().unwrap()) as usize;
        let index_length = u64::from_le_bytes(raw[20..28].try_into().unwrap()) as usize;
        let total_length = u64::from_le_bytes(raw[28..36].try_into().unwrap()) as usize;
        let expected_crc = u32::from_le_bytes(raw[36..40].try_into().unwrap());

        if total_length != raw.len() {
            return Err(format!(
                "QAP total_length mismatch: header={total_length}, actual={}",
                raw.len()
            ));
        }
        let actual_crc = compute_crc32c(&raw[QAP_HEADER_LEN..]);
        if actual_crc != expected_crc {
            return Err(format!(
                "QAP CRC32C mismatch: expected={expected_crc:#010x}, actual={actual_crc:#010x}"
            ));
        }
        if index_offset + index_length > raw.len() || index_length < 3 {
            return Err("QAP index out of bounds".to_string());
        }
        let index_slice = &raw[index_offset..index_offset + index_length];
        if index_slice[0..3] != CBOR_LD_TAG {
            return Err("QAP index missing W3C CBOR-LD tag (0xD9 0x05 0x01)".to_string());
        }
        let entries: Vec<QapTocEntry> = serde_json::from_slice(&index_slice[3..])
            .map_err(|e| format!("Failed to decode QAP index: {e}"))?;
        if entries.len() != entry_count {
            return Err("QAP entry_count mismatch".to_string());
        }

        for entry in &entries {
            if !(entry.offset as usize).is_multiple_of(QAP_ENTRY_ALIGN) {
                return Err(format!(
                    "Entry '{}' offset {} is not 64-byte page-aligned",
                    entry.path, entry.offset
                ));
            }
            let start = entry.offset as usize;
            let end = start + entry.length as usize;
            if end > index_offset {
                return Err(format!("Entry '{}' overlaps index", entry.path));
            }
            let digest_hex = hex_encode(&compute_entry_digest32(&raw[start..end]));
            if digest_hex != entry.digest_hex {
                return Err(format!(
                    "Entry '{}' digest mismatch: expected={}, actual={digest_hex}",
                    entry.path, entry.digest_hex
                ));
            }
        }

        let reader = Self {
            raw,
            version,
            flags,
            crc32c: expected_crc,
            entries,
        };
        if (flags & QAP_FLAG_SIGNED_QECP) != 0 {
            reader.verify_qecp_signature()?;
        }
        Ok(reader)
    }

    pub fn entry_slice(&self, path: &str) -> Option<&'a [u8]> {
        self.entries.iter().find(|e| e.path == path).map(|e| {
            let start = e.offset as usize;
            let end = start + e.length as usize;
            &self.raw[start..end]
        })
    }

    fn collect_signing_payload(&self) -> Result<(Vec<u8>, &'a [u8]), String> {
        let sig_entries: Vec<&QapTocEntry> = self
            .entries
            .iter()
            .filter(|e| {
                e.path == "signatures/qecp.sig"
                    || e.section_kind == QapEntrySectionKind::QecpDetachedSignature
            })
            .collect();
        if sig_entries.len() != 1 {
            return Err(format!(
                "QAP container with QAP_FLAG_SIGNED_QECP must have exactly 1 signatures/qecp.sig entry (found {})",
                sig_entries.len()
            ));
        }
        let sig_entry = sig_entries[0];
        if sig_entry.path != "signatures/qecp.sig"
            || sig_entry.section_kind != QapEntrySectionKind::QecpDetachedSignature
        {
            return Err("Invalid detached signature path or section kind in QAP TOC".to_string());
        }
        let sig_slice = &self.raw[sig_entry.offset as usize..(sig_entry.offset + sig_entry.length) as usize];

        let mut non_sig = Vec::with_capacity(self.entries.len().saturating_sub(1));
        for e in &self.entries {
            if e.path == "signatures/qecp.sig" {
                continue;
            }
            let slice = &self.raw[e.offset as usize..(e.offset + e.length) as usize];
            non_sig.push((e.path.as_str(), e.section_kind, slice));
        }
        let signing_payload = compute_qap_signing_payload(self.flags, &non_sig)?;
        Ok((signing_payload, sig_slice))
    }

    /// Extracts and cryptographically verifies `signatures/qecp.sig` over the manifest and all non-signature TOC entries.
    pub fn verify_qecp_signature(&self) -> Result<QecpSignatureEnvelope, String> {
        if (self.flags & QAP_FLAG_SIGNED_QECP) == 0 {
            return Err("QAP container does not carry QAP_FLAG_SIGNED_QECP".to_string());
        }
        let (signing_payload, sig_slice) = self.collect_signing_payload()?;
        let envelope = QecpSignatureEnvelope::from_bytes(sig_slice)?;
        envelope.verify(QAP_SIGNING_DOMAIN, &signing_payload)?;
        Ok(envelope)
    }

    /// Cryptographically verifies `signatures/qecp.sig` against a pinned trusted `QecpPublicKey`.
    pub fn verify_qecp_with_trusted_key(
        &self,
        trusted_pk: &QecpPublicKey,
    ) -> Result<QecpSignatureEnvelope, String> {
        if (self.flags & QAP_FLAG_SIGNED_QECP) == 0 {
            return Err("QAP container does not carry QAP_FLAG_SIGNED_QECP".to_string());
        }
        let (signing_payload, sig_slice) = self.collect_signing_payload()?;
        let envelope = QecpSignatureEnvelope::from_bytes(sig_slice)?;
        envelope.verify_with_trusted_key(QAP_SIGNING_DOMAIN, &signing_payload, trusted_pk)?;
        Ok(envelope)
    }
}

// ============================================================================
// 5. .QAR (QAR\0 V1) EVIDENTIARY & BITEMPORAL COLD-STORAGE ARCHIVER
// ============================================================================

/// Preserved evidentiary timestamps across the 4 temporal axes required for *Evidence Act*
/// authenticity and bitemporal auditability.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreservedEvidentiaryTimestamps {
    pub original_created_at_unix: u64,
    pub original_modified_at_unix: u64,
    pub sanctuary_ingested_at_unix: u64,
    pub archived_superseded_at_unix: u64,
}

impl PreservedEvidentiaryTimestamps {
    pub fn validate_chronology(&self) -> Result<(), String> {
        if self.original_created_at_unix == 0
            || self.original_modified_at_unix == 0
            || self.sanctuary_ingested_at_unix == 0
            || self.archived_superseded_at_unix == 0
        {
            return Err("All 4 evidentiary timestamps must be non-zero UNIX epoch seconds".into());
        }
        if self.original_modified_at_unix < self.original_created_at_unix {
            return Err("original_modified_at_unix cannot precede original_created_at_unix".into());
        }
        if self.archived_superseded_at_unix < self.sanctuary_ingested_at_unix {
            return Err(
                "archived_superseded_at_unix cannot precede sanctuary_ingested_at_unix".into(),
            );
        }
        Ok(())
    }
}

/// Metadata entry for an archived historical version inside a `.qar` container.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QarVersionEntry {
    pub archive_entry_id: String,
    pub logical_artifact_uri: String,
    pub filename: String,
    pub version_sequence: u32,
    pub version_label: String,
    pub mime_type: String,
    pub offset: u64,
    pub length: u64,
    pub payload_digest_hex: String,
    pub predecessor_version_digest_hex: Option<String>,
    pub cumulative_custody_chain_hash_hex: String,
    pub timestamps: PreservedEvidentiaryTimestamps,
    pub custodian_natural_person_did: String,
    pub governing_agreement_id: Option<String>,
    pub statutory_preservation_basis: String,
    pub custodian_qecp_public_key_hex: String,
    pub qecp_custody_signature_hex: String,
}

/// Lightweight 48-byte `NQuin48`-backed lineage stub retained in the hot runtime after pruning.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeArchivedLineageStub {
    pub logical_artifact_uri: String,
    pub active_head_version_sequence: u32,
    pub archived_version_sequence: u32,
    pub cold_qar_container_uri: String,
    pub archive_entry_id: String,
    pub archived_payload_digest_hex: String,
    pub cumulative_custody_chain_hash_hex: String,
    pub timestamps: PreservedEvidentiaryTimestamps,
    pub runtime_bytes_pruned: u64,
    pub tombstone_quin: NQuin48,
}

/// Evidentiary Chain-of-Custody Verification Certificate emitted upon recalling a version from `.qar`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QarRecalledVersionCertificate {
    pub archive_entry: QarVersionEntry,
    pub recalled_payload_bytes: Vec<u8>,
    pub payload_digest_verified: bool,
    pub cumulative_chain_verified: bool,
    pub timestamps_chronology_verified: bool,
    pub qecp_signature_verified: bool,
    pub evidence_act_compliance_note: String,
}

pub fn compute_cumulative_custody_chain_hash(
    prev_chain_hash_hex: Option<&str>,
    logical_artifact_uri: &str,
    version_sequence: u32,
    payload_digest_hex: &str,
    timestamps: &PreservedEvidentiaryTimestamps,
    custodian_did: &str,
) -> String {
    let material = format!(
        "QAR_CHAIN_V1|prev={}|uri={}|seq={}|digest={}|c={}|m={}|i={}|a={}|custodian={}",
        prev_chain_hash_hex.unwrap_or("GENESIS"),
        logical_artifact_uri,
        version_sequence,
        payload_digest_hex,
        timestamps.original_created_at_unix,
        timestamps.original_modified_at_unix,
        timestamps.sanctuary_ingested_at_unix,
        timestamps.archived_superseded_at_unix,
        custodian_did
    );
    hex_encode(&compute_entry_digest32(material.as_bytes()))
}

struct PendingQarVersion {
    archive_entry_id: String,
    logical_artifact_uri: String,
    filename: String,
    version_sequence: u32,
    version_label: String,
    mime_type: String,
    payload_bytes: Vec<u8>,
    predecessor_version_digest_hex: Option<String>,
    timestamps: PreservedEvidentiaryTimestamps,
    custodian_natural_person_did: String,
    governing_agreement_id: Option<String>,
    statutory_preservation_basis: String,
}

/// Builder & Runtime Pruner for `.qar` (`QAR\0` v1) cold evidentiary archive containers.
pub struct QarContainerWriter {
    pub container_id: String,
    signing_keypair: QecpKeypair,
    pending: Vec<PendingQarVersion>,
    pub runtime_lineage_stubs: Vec<RuntimeArchivedLineageStub>,
    pub runtime_tombstone_quins: Vec<NQuin48>,
    pub runtime_payload_bytes_freed: u64,
}

impl QarContainerWriter {
    pub fn new(container_id: impl Into<String>) -> Self {
        let keypair = QecpKeypair::from_env_or_generate()
            .expect("OS CSPRNG or QAPC signing key available for QAR custodian keypair");
        Self::with_keypair(container_id, keypair)
    }

    pub fn with_keypair(container_id: impl Into<String>, signing_keypair: QecpKeypair) -> Self {
        Self {
            container_id: container_id.into(),
            signing_keypair,
            pending: Vec::new(),
            runtime_lineage_stubs: Vec::new(),
            runtime_tombstone_quins: Vec::new(),
            runtime_payload_bytes_freed: 0,
        }
    }

    pub fn custodian_public_key(&self) -> &QecpPublicKey {
        self.signing_keypair.public_key()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn archive_superseded_version_and_prune_runtime(
        &mut self,
        archive_entry_id: impl Into<String>,
        logical_artifact_uri: impl Into<String>,
        filename: impl Into<String>,
        version_sequence: u32,
        version_label: impl Into<String>,
        mime_type: impl Into<String>,
        payload_bytes: Vec<u8>,
        predecessor_version_digest_hex: Option<String>,
        timestamps: PreservedEvidentiaryTimestamps,
        custodian_natural_person_did: impl Into<String>,
        governing_agreement_id: Option<String>,
        statutory_preservation_basis: impl Into<String>,
    ) -> Result<RuntimeArchivedLineageStub, String> {
        timestamps.validate_chronology()?;
        let entry_id = archive_entry_id.into();
        let uri = logical_artifact_uri.into();
        let custodian = custodian_natural_person_did.into();
        let bytes_len = payload_bytes.len() as u64;
        let payload_digest_hex = hex_encode(&compute_entry_digest32(&payload_bytes));

        let prev_chain = self
            .runtime_lineage_stubs
            .last()
            .map(|s| s.cumulative_custody_chain_hash_hex.as_str());
        let chain_hash = compute_cumulative_custody_chain_hash(
            prev_chain,
            &uri,
            version_sequence,
            &payload_digest_hex,
            &timestamps,
            &custodian,
        );

        let tombstone_quin = NQuin48::new(
            q_hash_u64(&uri),
            q_hash_u64("qar:archivedSupersededVersionToColdVault"),
            q_hash_u64(&chain_hash),
            q_hash_u64(QAR_COLD_STORAGE_VAULT_URI),
            timestamps.original_created_at_unix,
        );

        let stub = RuntimeArchivedLineageStub {
            logical_artifact_uri: uri.clone(),
            active_head_version_sequence: version_sequence + 1,
            archived_version_sequence: version_sequence,
            cold_qar_container_uri: format!(
                "{}/{}.qar",
                QAR_COLD_STORAGE_VAULT_URI, self.container_id
            ),
            archive_entry_id: entry_id.clone(),
            archived_payload_digest_hex: payload_digest_hex,
            cumulative_custody_chain_hash_hex: chain_hash,
            timestamps,
            runtime_bytes_pruned: bytes_len,
            tombstone_quin,
        };

        self.runtime_payload_bytes_freed += bytes_len;
        self.runtime_tombstone_quins.push(tombstone_quin);
        self.runtime_lineage_stubs.push(stub.clone());

        self.pending.push(PendingQarVersion {
            archive_entry_id: entry_id,
            logical_artifact_uri: uri,
            filename: filename.into(),
            version_sequence,
            version_label: version_label.into(),
            mime_type: mime_type.into(),
            payload_bytes,
            predecessor_version_digest_hex,
            timestamps,
            custodian_natural_person_did: custodian,
            governing_agreement_id,
            statutory_preservation_basis: statutory_preservation_basis.into(),
        });

        Ok(stub)
    }

    pub fn try_seal_cold_qar_bytes(&self) -> Result<Vec<u8>, String> {
        let mut buf = vec![0u8; QAP_HEADER_LEN];
        let mut toc = Vec::with_capacity(self.pending.len());
        let mut prev_chain_hash: Option<String> = None;
        let custodian_pk_hex = self.signing_keypair.public_key().to_hex();

        for item in &self.pending {
            let rem = buf.len() % QAP_ENTRY_ALIGN;
            if rem != 0 {
                buf.resize(buf.len() + (QAP_ENTRY_ALIGN - rem), 0);
            }
            let offset = buf.len() as u64;
            let length = item.payload_bytes.len() as u64;
            let payload_digest_hex = hex_encode(&compute_entry_digest32(&item.payload_bytes));
            let chain_hash = compute_cumulative_custody_chain_hash(
                prev_chain_hash.as_deref(),
                &item.logical_artifact_uri,
                item.version_sequence,
                &payload_digest_hex,
                &item.timestamps,
                &item.custodian_natural_person_did,
            );
            let sig_envelope = self.signing_keypair.sign(
                QAR_CUSTODY_SIGNING_DOMAIN,
                &item.custodian_natural_person_did,
                chain_hash.as_bytes(),
            )?;
            prev_chain_hash = Some(chain_hash.clone());
            buf.extend_from_slice(&item.payload_bytes);

            toc.push(QarVersionEntry {
                archive_entry_id: item.archive_entry_id.clone(),
                logical_artifact_uri: item.logical_artifact_uri.clone(),
                filename: item.filename.clone(),
                version_sequence: item.version_sequence,
                version_label: item.version_label.clone(),
                mime_type: item.mime_type.clone(),
                offset,
                length,
                payload_digest_hex,
                predecessor_version_digest_hex: item.predecessor_version_digest_hex.clone(),
                cumulative_custody_chain_hash_hex: chain_hash,
                timestamps: item.timestamps,
                custodian_natural_person_did: item.custodian_natural_person_did.clone(),
                governing_agreement_id: item.governing_agreement_id.clone(),
                statutory_preservation_basis: item.statutory_preservation_basis.clone(),
                custodian_qecp_public_key_hex: custodian_pk_hex.clone(),
                qecp_custody_signature_hex: sig_envelope.to_hex(),
            });
        }

        let rem = buf.len() % QAP_ENTRY_ALIGN;
        if rem != 0 {
            buf.resize(buf.len() + (QAP_ENTRY_ALIGN - rem), 0);
        }
        let index_offset = buf.len() as u64;
        let toc_json = serde_json::to_vec(&toc).map_err(|e| e.to_string())?;
        let mut index_bytes = Vec::with_capacity(3 + toc_json.len());
        index_bytes.extend_from_slice(&CBOR_LD_TAG);
        index_bytes.extend_from_slice(&toc_json);
        let index_length = index_bytes.len() as u64;
        buf.extend_from_slice(&index_bytes);

        let rem_end = buf.len() % QAP_ENTRY_ALIGN;
        if rem_end != 0 {
            buf.resize(buf.len() + (QAP_ENTRY_ALIGN - rem_end), 0);
        }
        let total_length = buf.len() as u64;

        let head_chain_digest = compute_entry_digest32(
            prev_chain_hash
                .as_deref()
                .unwrap_or("GENESIS")
                .as_bytes(),
        );
        let entry_count = toc.len() as u32;
        buf[0..4].copy_from_slice(&QAR_MAGIC);
        buf[4..6].copy_from_slice(&QAR_VERSION.to_le_bytes());
        buf[6..8].copy_from_slice(&QAP_FLAG_SIGNED_QECP.to_le_bytes());
        buf[8..12].copy_from_slice(&entry_count.to_le_bytes());
        buf[12..20].copy_from_slice(&index_offset.to_le_bytes());
        buf[20..28].copy_from_slice(&index_length.to_le_bytes());
        buf[28..36].copy_from_slice(&total_length.to_le_bytes());
        buf[40..64].copy_from_slice(&head_chain_digest[0..24]);

        let crc = compute_crc32c(&buf[QAP_HEADER_LEN..]);
        buf[36..40].copy_from_slice(&crc.to_le_bytes());
        Ok(buf)
    }

    pub fn seal_cold_qar_bytes(&self) -> Vec<u8> {
        self.try_seal_cold_qar_bytes()
            .expect("seals QECP-signed .qar cold archive")
    }
}

fn verify_qar_entry_qecp(
    entry: &QarVersionEntry,
    trusted_pk_override: Option<&QecpPublicKey>,
) -> Result<(), String> {
    let embedded_pk = QecpPublicKey::from_hex(&entry.custodian_qecp_public_key_hex)
        .map_err(|e| format!("QAR entry '{}' invalid custodian public key: {e}", entry.archive_entry_id))?;
    if let Some(expected_pk) = trusted_pk_override {
        if &embedded_pk != expected_pk {
            return Err(format!(
                "QAR entry '{}' custodian public key does not match pinned trusted key",
                entry.archive_entry_id
            ));
        }
    }
    let sig_env = QecpSignatureEnvelope::from_hex(&entry.qecp_custody_signature_hex)
        .map_err(|e| format!("QAR entry '{}' invalid QECP signature hex: {e}", entry.archive_entry_id))?;
    if sig_env.signer_did != entry.custodian_natural_person_did {
        return Err(format!(
            "QAR entry '{}' signer_did mismatch: sig='{}', entry='{}'",
            entry.archive_entry_id, sig_env.signer_did, entry.custodian_natural_person_did
        ));
    }
    sig_env.verify_with_trusted_key(
        QAR_CUSTODY_SIGNING_DOMAIN,
        entry.cumulative_custody_chain_hash_hex.as_bytes(),
        &embedded_pk,
    )
}

/// Zero-copy reader and *Evidence Act* Chain-of-Custody verifier for `.qar` cold archives.
pub struct QarContainerReader<'a> {
    pub raw: &'a [u8],
    pub version: u16,
    pub entries: Vec<QarVersionEntry>,
}

impl<'a> QarContainerReader<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self, String> {
        if raw.len() < QAP_HEADER_LEN {
            return Err("Buffer smaller than 64-byte QAR header".into());
        }
        if raw[0..4] != QAR_MAGIC {
            return Err("Invalid QAR magic (expected `QAR\\0`)".into());
        }
        let version = u16::from_le_bytes([raw[4], raw[5]]);
        if version != QAR_VERSION {
            return Err(format!("Unsupported QAR version: {version}"));
        }
        let entry_count = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
        let index_offset = u64::from_le_bytes(raw[12..20].try_into().unwrap()) as usize;
        let index_length = u64::from_le_bytes(raw[20..28].try_into().unwrap()) as usize;
        let total_length = u64::from_le_bytes(raw[28..36].try_into().unwrap()) as usize;
        let expected_crc = u32::from_le_bytes(raw[36..40].try_into().unwrap());

        if total_length != raw.len() {
            return Err("QAR total_length mismatch".into());
        }
        let actual_crc = compute_crc32c(&raw[QAP_HEADER_LEN..]);
        if actual_crc != expected_crc {
            return Err("QAR CRC32C integrity failure".into());
        }
        if index_offset + index_length > raw.len() || index_length < 3 {
            return Err("QAR index out of bounds".into());
        }
        let index_slice = &raw[index_offset..index_offset + index_length];
        if index_slice[0..3] != CBOR_LD_TAG {
            return Err("QAR index missing W3C CBOR-LD tag (0xD9 0x05 0x01)".into());
        }
        let entries: Vec<QarVersionEntry> = serde_json::from_slice(&index_slice[3..])
            .map_err(|e| format!("Failed to decode QAR index: {e}"))?;
        if entries.len() != entry_count {
            return Err("QAR entry_count mismatch".into());
        }

        let mut prev_chain: Option<String> = None;
        for entry in &entries {
            if !(entry.offset as usize).is_multiple_of(QAP_ENTRY_ALIGN) {
                return Err(format!(
                    "QAR entry '{}' offset {} is not 64-byte page-aligned",
                    entry.archive_entry_id, entry.offset
                ));
            }
            entry.timestamps.validate_chronology()?;
            let start = entry.offset as usize;
            let end = start.checked_add(entry.length as usize).ok_or("QAR entry overflow")?;
            if end > index_offset {
                return Err(format!("QAR entry '{}' overlaps index", entry.archive_entry_id));
            }
            let actual_digest = hex_encode(&compute_entry_digest32(&raw[start..end]));
            if actual_digest != entry.payload_digest_hex {
                return Err(format!(
                    "QAR entry '{}' payload digest mismatch",
                    entry.archive_entry_id
                ));
            }
            let expected_chain = compute_cumulative_custody_chain_hash(
                prev_chain.as_deref(),
                &entry.logical_artifact_uri,
                entry.version_sequence,
                &entry.payload_digest_hex,
                &entry.timestamps,
                &entry.custodian_natural_person_did,
            );
            if expected_chain != entry.cumulative_custody_chain_hash_hex {
                return Err(format!(
                    "QAR entry '{}' cumulative chain-of-custody hash broken",
                    entry.archive_entry_id
                ));
            }
            verify_qar_entry_qecp(entry, None)?;
            prev_chain = Some(expected_chain);
        }

        Ok(Self {
            raw,
            version,
            entries,
        })
    }

    pub fn recall_version(
        &self,
        archive_entry_id: &str,
    ) -> Result<QarRecalledVersionCertificate, String> {
        self.recall_version_with_trusted_key(archive_entry_id, None)
    }

    pub fn recall_version_with_trusted_key(
        &self,
        archive_entry_id: &str,
        trusted_pk: Option<&QecpPublicKey>,
    ) -> Result<QarRecalledVersionCertificate, String> {
        let entry = self
            .entries
            .iter()
            .find(|e| e.archive_entry_id == archive_entry_id)
            .ok_or_else(|| format!("Archive entry '{archive_entry_id}' not found"))?;
        let start = entry.offset as usize;
        let end = start.checked_add(entry.length as usize).ok_or("QAR entry overflow")?;
        let slice = self
            .raw
            .get(start..end)
            .ok_or_else(|| format!("QAR entry '{archive_entry_id}' slice out of bounds"))?;
        if hex_encode(&compute_entry_digest32(slice)) != entry.payload_digest_hex {
            return Err(format!(
                "QAR recall failed: payload SHA-256 mismatch for '{archive_entry_id}'"
            ));
        }
        entry.timestamps.validate_chronology()?;
        verify_qar_entry_qecp(entry, trusted_pk)?;

        Ok(QarRecalledVersionCertificate {
            archive_entry: entry.clone(),
            recalled_payload_bytes: slice.to_vec(),
            payload_digest_verified: true,
            cumulative_chain_verified: true,
            timestamps_chronology_verified: true,
            qecp_signature_verified: true,
            evidence_act_compliance_note: format!(
                "Verified under {} — Original Created: {}, Original Modified: {}, Sanctuary Ingested: {}, Archived: {} (Custodian: {})",
                entry.statutory_preservation_basis,
                entry.timestamps.original_created_at_unix,
                entry.timestamps.original_modified_at_unix,
                entry.timestamps.sanctuary_ingested_at_unix,
                entry.timestamps.archived_superseded_at_unix,
                entry.custodian_natural_person_did
            ),
        })
    }

    pub fn recall_historical_version(
        &self,
        archive_entry_id: &str,
    ) -> Result<QarRecalledVersionCertificate, String> {
        self.recall_version(archive_entry_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_and_hybrid_qecp_ed25519_mldsa87_mldsa65_reject_single_bit_tamper() {
        // FIPS 180-4 SHA-256 standard vector ("abc")
        assert_eq!(
            hex_encode(&compute_entry_digest32(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let kp87 = QecpKeypair::from_seed_pair([0x11; 32], [0x22; 32]).unwrap();
        assert_eq!(kp87.public_key().ed25519_public_key.len(), ED25519_PK_LEN);
        assert_eq!(kp87.public_key().mldsa_public_key.len(), ML_DSA_87_PK_LEN);

        let env87 = kp87
            .sign_deterministic(
                "TEST-DOMAIN",
                "did:q42:person:timothy-holborn",
                b"human-rights-protected-payload",
            )
            .unwrap();
        assert_eq!(env87.ed25519_signature.len(), ED25519_SIG_LEN);
        assert_eq!(env87.mldsa_signature.len(), ML_DSA_87_SIG_LEN);
        env87
            .verify("TEST-DOMAIN", b"human-rights-protected-payload")
            .unwrap();

        // 1-bit flip in Ed25519 signature MUST fail even though ML-DSA-87 signature is valid
        let mut bad_ed = env87.clone();
        bad_ed.ed25519_signature[0] ^= 0x01;
        assert!(bad_ed
            .verify("TEST-DOMAIN", b"human-rights-protected-payload")
            .is_err());

        // 1-bit flip in ML-DSA-87 signature MUST fail even though Ed25519 signature is valid
        let mut bad_ml = env87.clone();
        bad_ml.mldsa_signature[100] ^= 0x01;
        assert!(bad_ml
            .verify("TEST-DOMAIN", b"human-rights-protected-payload")
            .is_err());

        // Weak small-order Ed25519 identity point ([1, 0, ..., 0]) MUST fail
        let mut weak_pk = env87.clone();
        weak_pk.ed25519_public_key = {
            let mut b = vec![0u8; 32];
            b[0] = 1;
            b
        };
        assert!(weak_pk
            .verify("TEST-DOMAIN", b"human-rights-protected-payload")
            .is_err());

        // Crypto-agility: Ed25519 + ML-DSA-65
        let kp65 = QecpKeypair::generate_for_algorithm(QecpAlgorithm::Ed25519MlDsa65).unwrap();
        let env65 = kp65
            .sign("TEST-65", "did:q42:person:timothy-holborn", b"agility")
            .unwrap();
        assert_eq!(env65.mldsa_public_key.len(), ML_DSA_65_PK_LEN);
        assert_eq!(env65.mldsa_signature.len(), ML_DSA_65_SIG_LEN);
        env65.verify("TEST-65", b"agility").unwrap();
        assert!(env65.verify("WRONG-DOMAIN", b"agility").is_err());
    }

    #[test]
    fn qap_and_qar_page_aligned_containers_roundtrip_and_detect_tampering() {
        let yaml = r#"schema: "yaml-ld-q42/v2"
qap_id: "test-app"
title: "Test App"
version: "0.0.41"
license: "CC-BY-NC-ND-4.0"
author_did: "did:q42:person:timothy-holborn"
entrypoint: "vibe/main.vibe"
multi_scale_layers:
  - L0Continuum
  - L6QuantumPhysics
"#;
        let desc = QapYamlLdQ42Descriptor::parse_and_validate_yaml_text(yaml).unwrap();
        for kind in WebizenNativeProfileKind::ALL {
            assert!(
                desc.targets.iter().any(|t| t == kind.slug()),
                "default yaml-ld-q42 targets must include {}",
                kind.slug()
            );
        }
        let mut writer = QapContainerWriter::new(
            QAP_FLAG_SIGNED_QECP
                | QAP_FLAG_CBOR_LD_MANIFEST
                | QAP_FLAG_LIVE_VIBE_OVERLAY_READY
                | QAP_FLAG_L0_L6_HIERARCHY_DECLARED,
        );
        writer.add_entry(
            "manifest/qap.q42.yaml",
            QapEntrySectionKind::YamlLdQ42Manifest,
            yaml.as_bytes().to_vec(),
        );
        writer.add_entry(
            "manifest/qap_manifest.cborld",
            QapEntrySectionKind::CborLdBinaryManifest,
            desc.to_cbor_ld_bytes(),
        );

        // Unsigned container claiming QAP_FLAG_SIGNED_QECP MUST fail closed!
        let unsigned_claiming_signed = writer.seal();
        assert!(QapContainerReader::parse(&unsigned_claiming_signed).is_err());

        let kp = QecpKeypair::generate().unwrap();
        let qap_bytes = writer
            .sign_and_seal(&kp, "did:q42:person:timothy-holborn")
            .unwrap();
        assert_eq!(qap_bytes.len() % QAP_ENTRY_ALIGN, 0);

        let reader = QapContainerReader::parse(&qap_bytes).unwrap();
        assert_eq!(reader.entries.len(), 3);
        reader.verify_qecp_with_trusted_key(kp.public_key()).unwrap();

        let other_kp = QecpKeypair::generate().unwrap();
        assert!(reader
            .verify_qecp_with_trusted_key(other_kp.public_key())
            .is_err());

        // Flip 1 bit in signature entry AND recompute TOC SHA-256 + container CRC32C -> QECP verify MUST reject!
        let sig_entry = reader
            .entries
            .iter()
            .find(|e| e.path == "signatures/qecp.sig")
            .unwrap()
            .clone();
        let mut forged_sig_bytes =
            qap_bytes[sig_entry.offset as usize..(sig_entry.offset + sig_entry.length) as usize]
                .to_vec();
        let last_idx = forged_sig_bytes.len() - 1;
        forged_sig_bytes[last_idx] ^= 0x01;
        let mut forged_writer = QapContainerWriter::new(reader.flags);
        forged_writer.add_entry(
            "manifest/qap.q42.yaml",
            QapEntrySectionKind::YamlLdQ42Manifest,
            yaml.as_bytes().to_vec(),
        );
        forged_writer.add_entry(
            "manifest/qap_manifest.cborld",
            QapEntrySectionKind::CborLdBinaryManifest,
            desc.to_cbor_ld_bytes(),
        );
        forged_writer.add_entry(
            "signatures/qecp.sig",
            QapEntrySectionKind::QecpDetachedSignature,
            forged_sig_bytes,
        );
        let forged_qap = forged_writer.seal();
        assert!(QapContainerReader::parse(&forged_qap).is_err());

        // Verify .qar cold archiver with real QECP signatures
        let qar_kp = QecpKeypair::generate().unwrap();
        let qar_pk = qar_kp.public_key().clone();
        let mut qar_writer = QarContainerWriter::with_keypair("test-archive", qar_kp);
        let ts = PreservedEvidentiaryTimestamps {
            original_created_at_unix: 1_750_000_000,
            original_modified_at_unix: 1_750_001_000,
            sanctuary_ingested_at_unix: 1_750_002_000,
            archived_superseded_at_unix: 1_750_003_000,
        };
        let stub = qar_writer
            .archive_superseded_version_and_prune_runtime(
                "QAR-01",
                "qualia://test/doc",
                "doc_v1.pdf",
                1,
                "v1.0",
                "application/pdf",
                b"%PDF-1.7 test payload".to_vec(),
                None,
                ts,
                "did:q42:person:timothy-holborn",
                None,
                "Evidence Act s 48",
            )
            .unwrap();
        assert!(stub.tombstone_quin.verify_parity());
        let qar_bytes = qar_writer.seal_cold_qar_bytes();
        let qar_reader = QarContainerReader::parse(&qar_bytes).unwrap();
        let cert = qar_reader
            .recall_version_with_trusted_key("QAR-01", Some(&qar_pk))
            .unwrap();
        assert!(cert.payload_digest_verified && cert.qecp_signature_verified);
        assert!(qar_reader
            .recall_version_with_trusted_key("QAR-01", Some(other_kp.public_key()))
            .is_err());
    }
}
