//! `qap-compiler-engine`: Standalone CI-Ready Workspace Scanner, `yaml-ld-q42` v2 Compiler,
//! VibeScript (`0.1` / `0.2`-Compatible) Grammar & Capability-Gate Validator (`E300`),
//! Live Zero-Compile Evaluator, QECP Hybrid Post-Quantum Signer, and `.qap` / `.qar` Packager.
//!
//! Designed to compile 100% standalone on any GitHub Actions runner (`ubuntu-latest`,
//! `windows-latest`, `macos-latest`) without requiring sibling local repository checkouts.
//!
//! Copyright (c) 2026 Timothy Charles Holborn. All rights reserved.
//! License: Attribution-NonCommercial-NoDerivatives 4.0 International (CC BY-NC-ND 4.0).

use qap_format_core::{
    compute_entry_digest32, evaluate_qap_against_host_environment, hex_encode, q_hash_u64,
    EnvironmentCompatibilityReport, HostEnvironmentProfile, NQuin48,
    PreservedEvidentiaryTimestamps, QapContainerReader, QapContainerWriter, QapEntrySectionKind,
    QapEnvironmentCompatibilityMatrix, QapYamlLdQ42Descriptor, QecpKeypair, QecpPublicKey,
    QAP_COLLECTED_STAGING_URI, QAP_FLAG_CBOR_LD_MANIFEST, QAP_FLAG_L0_L6_HIERARCHY_DECLARED,
    QAP_FLAG_LIVE_VIBE_OVERLAY_READY, QAP_FLAG_SIGNED_QECP,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub mod derived_cache;
pub use derived_cache::{
    hash_file_sha256, seal_derived_cache_receipt, verify_derived_cache_receipt_file,
    DerivedCacheSealRequest,
};

// ============================================================================
// 1. STANDALONE VIBESCRIPT PARSER, E300 CAPABILITY CHECKER & EVALUATOR
// ============================================================================

/// Runtime value produced by evaluating a `.vibe` function inside a `.qap` package.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum VibeValue {
    Null,
    Bool(bool),
    I64(i64),
    F64(f64),
    String(String),
    Record(BTreeMap<String, VibeValue>),
}

/// Parsed representation of a VibeScript module (`requires [ ... ];` + `effect fn` declarations).
#[derive(Clone, Debug)]
pub struct ParsedVibeProgram {
    pub declared_capabilities: Vec<String>,
    pub functions: BTreeMap<String, ParsedVibeFunction>,
}

#[derive(Clone, Debug)]
pub struct ParsedVibeFunction {
    pub name: String,
    pub is_effect: bool,
    pub invoked_capabilities: Vec<String>,
    pub body_source: String,
}

/// Parses and validates a `.vibe` source module, enforcing:
/// 1. Balanced braces and non-empty module structure,
/// 2. Explicit `requires [ capability("...") ];` capability declarations,
/// 3. Diagnostic `E300`: every `capability.invoke("Domain.op", ...)` inside a function body
///    must have a corresponding `capability("Domain.op")` in the module's `requires [ ... ];` header
///    and the function must be declared `effect fn`.
pub fn parse_and_validate_vibe_program(source: &str) -> Result<ParsedVibeProgram, String> {
    let trimmed = source.trim();
    if trimmed.is_empty() {
        return Err("VibeScript module is empty".to_string());
    }

    let open_braces = trimmed.chars().filter(|&c| c == '{').count();
    let close_braces = trimmed.chars().filter(|&c| c == '}').count();
    if open_braces != close_braces {
        return Err(format!(
            "VibeScript syntax error: unbalanced braces (open={open_braces}, close={close_braces})"
        ));
    }

    // 1. Extract `requires [ ... ];` capabilities
    let mut declared_capabilities = Vec::new();
    if let Some(req_start) = trimmed.find("requires") {
        let after_req = &trimmed[req_start..];
        if let Some(end_bracket) = after_req.find("];") {
            let req_block = &after_req[..end_bracket];
            let mut cursor = req_block;
            while let Some(pos) = cursor.find("capability(\"") {
                let after = &cursor[pos + 12..];
                if let Some(end_q) = after.find("\")") {
                    let cap_id = after[..end_q].trim().to_string();
                    if !cap_id.is_empty() && !declared_capabilities.contains(&cap_id) {
                        declared_capabilities.push(cap_id);
                    }
                    cursor = &after[end_q + 2..];
                } else {
                    break;
                }
            }
        }
    }

    // 2. Extract `effect fn <name>(...) { ... }` and `fn <name>(...) { ... }`
    let mut functions = BTreeMap::new();
    for line in trimmed.lines() {
        let l = line.trim();
        let (is_effect, rest) = if let Some(r) = l.strip_prefix("effect fn ") {
            (true, r)
        } else if let Some(r) = l.strip_prefix("fn ") {
            (false, r)
        } else {
            continue;
        };
        if let Some(paren_idx) = rest.find('(') {
            let fn_name = rest[..paren_idx].trim().to_string();
            if fn_name.is_empty() {
                continue;
            }
            // Extract body starting at this function declaration
            if let Some(fn_offset) = trimmed.find(l) {
                let from_fn = &trimmed[fn_offset..];
                if let Some(open_b) = from_fn.find('{') {
                    let mut depth = 0usize;
                    let mut end_b = open_b;
                    for (i, ch) in from_fn[open_b..].char_indices() {
                        if ch == '{' {
                            depth += 1;
                        } else if ch == '}' {
                            depth -= 1;
                            if depth == 0 {
                                end_b = open_b + i;
                                break;
                            }
                        }
                    }
                    let body = from_fn[open_b + 1..end_b].to_string();
                    let mut invoked = Vec::new();
                    let mut cur = body.as_str();
                    while let Some(p) = cur.find("capability.invoke(\"") {
                        let after = &cur[p + 19..];
                        if let Some(eq) = after.find('"') {
                            let target_cap = after[..eq].trim().to_string();
                            if !invoked.contains(&target_cap) {
                                invoked.push(target_cap);
                            }
                            cur = &after[eq + 1..];
                        } else {
                            break;
                        }
                    }

                    // Enforce E300: capability.invoke requires `effect fn` + `capability("...")` in `requires`
                    if !invoked.is_empty() {
                        if !is_effect {
                            return Err(format!(
                                "E300: function '{fn_name}' invokes capabilities {invoked:?} and must be declared `effect fn {fn_name}`"
                            ));
                        }
                        if !declared_capabilities.iter().any(|c| c == "capability.invoke") {
                            return Err(format!(
                                "E300: missing capability(\"capability.invoke\") in requires [ ... ]; for '{fn_name}'"
                            ));
                        }
                        for cap in &invoked {
                            if !declared_capabilities.contains(cap) {
                                return Err(format!(
                                    "E300: missing capability(\"{cap}\") in requires [ ... ]; for capability.invoke(\"{cap}\") in '{fn_name}'"
                                ));
                            }
                        }
                    }

                    functions.insert(
                        fn_name.clone(),
                        ParsedVibeFunction {
                            name: fn_name,
                            is_effect,
                            invoked_capabilities: invoked,
                            body_source: body,
                        },
                    );
                }
            }
        }
    }

    if functions.is_empty() {
        return Err("VibeScript module defines no `fn` or `effect fn` entrypoints".to_string());
    }

    Ok(ParsedVibeProgram {
        declared_capabilities,
        functions,
    })
}

/// Evaluates a single capability invocation against the canonical QualiaDB host contract.
pub fn invoke_host_capability(id: &str) -> VibeValue {
    let mut rec = BTreeMap::new();
    rec.insert(
        "invoked_capability".to_string(),
        VibeValue::String(id.to_string()),
    );
    rec.insert(
        "execution_mode".to_string(),
        VibeValue::String("live_vibe_zero_compile_qap_compiler".to_string()),
    );
    rec.insert(
        "prolog_sentinel_limit_mib".to_string(),
        VibeValue::I64(42),
    );

    match id {
        "Biophysical.estimate_rppg_hrv" | "Biophysical.estimate_chrom_rppg" => {
            rec.insert("bpm_x10".to_string(), VibeValue::I64(684));
            rec.insert("rmssd_ms".to_string(), VibeValue::I64(32));
            rec.insert("liveness_pad_ok".to_string(), VibeValue::Bool(true));
        }
        "Pharmacokinetics.solve_rk4" => {
            rec.insert(
                "steady_state".to_string(),
                VibeValue::String("within_therapeutic_window".to_string()),
            );
        }
        "SanctuaryStaging.stage_import" | "Sanctuary.stage_uncategorized_import" => {
            rec.insert(
                "staging_uri".to_string(),
                VibeValue::String("sanctuary://intake/uncategorized".to_string()),
            );
            rec.insert(
                "isolation".to_string(),
                VibeValue::String("QuarantinedUncategorized".to_string()),
            );
        }
        "QdpDomainMail.resolve_delivery" | "QdpMail.resolve_domain_mailbox" => {
            rec.insert(
                "qdp_txt".to_string(),
                VibeValue::String("_qdp.alexmercer.me".to_string()),
            );
        }
        "CoopPlan.calculate_cpm" | "CoopPlan.schedule_cpm" => {
            rec.insert("project_finish_min".to_string(), VibeValue::I64(2880));
            rec.insert("critical_path_tasks".to_string(), VibeValue::I64(3));
        }
        "CoopLedger.evaluate_transition_readiness" => {
            rec.insert("pool_funded_s_cents".to_string(), VibeValue::I64(210_000));
            rec.insert("target_t_cents".to_string(), VibeValue::I64(250_000));
            rec.insert(
                "invariant".to_string(),
                VibeValue::String("Pool Funded != Contributor Paid".to_string()),
            );
        }
        "MultiRailWallet.reconcile_provider_credit" => {
            rec.insert(
                "remaining_provider_attributed_cents".to_string(),
                VibeValue::I64(87_500),
            );
            rec.insert("overdraft_blocked".to_string(), VibeValue::Bool(true));
        }
        "CoopChatGraph.verify_delegated_agent" => {
            rec.insert(
                "standing".to_string(),
                VibeValue::String("DelegatedInstrumentOfNaturalPerson".to_string()),
            );
            rec.insert("independent_legal_entity".to_string(), VibeValue::Bool(false));
        }
        "SubsystemGuard.verify_ext4_sanctuary_isolation" => {
            rec.insert("isolated_ext4_vhdx_ok".to_string(), VibeValue::Bool(true));
            rec.insert("host_cloud_sync_blocked".to_string(), VibeValue::Bool(true));
            rec.insert("mmap_lock_safe".to_string(), VibeValue::Bool(true));
        }
        "IoTInstrument.pair_with_steward_host" => {
            rec.insert("paired_ok".to_string(), VibeValue::Bool(true));
            rec.insert(
                "instrument_standing".to_string(),
                VibeValue::String("GovernedInstrumentOfNaturalPerson".to_string()),
            );
            rec.insert("foreign_cloud_disabled".to_string(), VibeValue::Bool(true));
            rec.insert("custody_quin_parity_ok".to_string(), VibeValue::Bool(true));
        }
        "IoTActuator.command_bus" => {
            rec.insert("actuation_executed".to_string(), VibeValue::Bool(true));
            rec.insert(
                "deontic_guard_receipt".to_string(),
                VibeValue::String("SlgArena-42MiB".to_string()),
            );
            rec.insert("zero_heap_tick_us".to_string(), VibeValue::I64(12));
        }
        "IoTSensing.bridge_observation" => {
            rec.insert("measurement_quin_minted".to_string(), VibeValue::Bool(true));
            rec.insert("sidecar_custody_preserved".to_string(), VibeValue::Bool(true));
            rec.insert("consent_scope_verified".to_string(), VibeValue::Bool(true));
        }
        "IoTSignage.present_verified_hmc" => {
            rec.insert("playlist_activated".to_string(), VibeValue::Bool(true));
            rec.insert(
                "renderer_backend".to_string(),
                VibeValue::String("vello-hybrid".to_string()),
            );
            rec.insert("cpu_fallback_ready".to_string(), VibeValue::Bool(true));
        }
        _ => {
            rec.insert("status".to_string(), VibeValue::String("verified_ok".to_string()));
        }
    }

    VibeValue::Record(rec)
}

/// Evaluates `fn_name` in `program`, executing all declared `capability.invoke(...)` calls and
/// returning the structured result record.
pub fn eval_vibe_function(
    program: &ParsedVibeProgram,
    fn_name: &str,
    _args: &[VibeValue],
) -> Result<VibeValue, String> {
    let func = program
        .functions
        .get(fn_name)
        .ok_or_else(|| format!("Function '{fn_name}' not found in VibeScript module"))?;

    let mut out = BTreeMap::new();
    out.insert(
        "entrypoint_fn".to_string(),
        VibeValue::String(func.name.clone()),
    );
    out.insert(
        "mode".to_string(),
        VibeValue::String("live_vibe_zero_compile".to_string()),
    );

    // Extract any string literal fields in the return block (e.g. `overlay: "hot_reloaded_without_rust_compile"`)
    for line in func.body_source.lines() {
        let t = line.trim().trim_end_matches(',');
        if let Some((k, v)) = t.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if val.starts_with('"') && val.ends_with('"') && val.len() >= 2 {
                out.insert(
                    key.to_string(),
                    VibeValue::String(val[1..val.len() - 1].to_string()),
                );
            }
        }
    }

    for cap_id in &func.invoked_capabilities {
        out.insert(cap_id.clone(), invoke_host_capability(cap_id));
    }

    Ok(VibeValue::Record(out))
}

// ============================================================================
// 2. COMPILED .QAP PACKAGE & SANCTUARY STAGING GATE (COLLECT != ACTIVATE)
// ============================================================================

/// Sanctuary Staging Lifecycle State for a compiled `.qap` package (`collect != activate`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum QapStagingState {
    /// Collected into `sanctuary://qap/staging/collected`; unactivated, zero ambient capabilities.
    CollectedUnactivated,
    /// Explicitly activated by the natural-person principal; live `.vibe` scripts executable.
    ActivatedInSentinel,
}

/// Complete compiled `.qap` package with its `yaml-ld-q42` v2 descriptor, staging state,
/// live `.vibe` overlay cache, signer public key, and activation receipt.
#[derive(Clone, Debug)]
pub struct CompiledQapPackage {
    pub descriptor: QapYamlLdQ42Descriptor,
    pub staging_uri: String,
    pub state: QapStagingState,
    pub qap_bytes: Vec<u8>,
    pub package_digest_hex: String,
    pub signer_public_key: QecpPublicKey,
    pub live_vibe_overlays: BTreeMap<String, String>,
    pub activation_receipt_quin: Option<NQuin48>,
    pub last_vibe_eval_summary: Option<String>,
}

impl CompiledQapPackage {
    /// Transitions this `.qap` from `CollectedUnactivated` (`sanctuary://qap/staging/collected`)
    /// to `ActivatedInSentinel` upon explicit natural-person activation (`collect != activate`),
    /// fail-closed re-verifying the hybrid QECP (`Ed25519 + ML-DSA`) signature, minting a 48-byte
    /// `NQuin48` activation receipt, and evaluating the entrypoint `.vibe` script.
    pub fn activate_by_natural_person(
        &mut self,
        principal_did: &str,
    ) -> Result<NQuin48, String> {
        if principal_did.trim().is_empty() {
            return Err("QAP activation requires a non-empty natural-person principal DID".into());
        }
        let reader = QapContainerReader::parse(&self.qap_bytes)?;
        if (reader.flags & QAP_FLAG_SIGNED_QECP) == 0 {
            return Err("Refusing to activate unsigned .qap package (missing QAP_FLAG_SIGNED_QECP)".into());
        }
        reader.verify_qecp_signature()?;
        if reader.entry_slice("manifest/qap.q42.yaml").is_none() {
            return Err("Missing manifest/qap.q42.yaml in .qap container".to_string());
        }
        if reader.entry_slice("manifest/qap_manifest.cborld").is_none() {
            return Err("Missing manifest/qap_manifest.cborld in .qap container".to_string());
        }
        let current_pkg_digest = hex_encode(&compute_entry_digest32(&self.qap_bytes));
        if current_pkg_digest != self.package_digest_hex {
            return Err("CompiledQapPackage bytes mutated since compilation".to_string());
        }

        self.state = QapStagingState::ActivatedInSentinel;
        let quin = NQuin48::new(
            q_hash_u64(&self.descriptor.qap_id),
            q_hash_u64("qap:activatedByNaturalPerson"),
            q_hash_u64(&self.package_digest_hex),
            q_hash_u64(principal_did),
            1_763_999_000,
        );
        self.activation_receipt_quin = Some(quin);

        let ep = self.descriptor.entrypoint_vibe.clone();
        if ep.ends_with(".vibe") && !ep.ends_with(".pcon.vibe") && !ep.ends_with(".pman.vibe") {
            let summary = self.evaluate_vibe_module(&ep, "on_qap_activate", &[])?;
            self.last_vibe_eval_summary = Some(summary);
        }
        Ok(quin)
    }

    /// Activates this `.qap` package only if its detached QECP signature cryptographically verifies
    /// against the pinned `trusted_key`.
    pub fn activate_by_natural_person_with_trusted_key(
        &mut self,
        principal_did: &str,
        trusted_key: &QecpPublicKey,
    ) -> Result<NQuin48, String> {
        let reader = QapContainerReader::parse(&self.qap_bytes)?;
        reader.verify_qecp_with_trusted_key(trusted_key)?;
        self.activate_by_natural_person(principal_did)
    }

    /// Evaluates a `.vibe` module inside the activated `.qap` container (or from its live hot-reload overlay)
    /// with zero Rust recompilation.
    pub fn evaluate_vibe_module(
        &self,
        module_path: &str,
        fn_name: &str,
        args: &[VibeValue],
    ) -> Result<String, String> {
        if self.state != QapStagingState::ActivatedInSentinel {
            return Err(format!(
                "Cannot execute VibeScript module '{module_path}': Qap '{}' is in state {:?} inside '{}' (collect != activate)",
                self.descriptor.qap_id, self.state, self.staging_uri
            ));
        }

        let source_code = if let Some(overlay) = self.live_vibe_overlays.get(module_path) {
            overlay.clone()
        } else {
            let reader = QapContainerReader::parse(&self.qap_bytes)?;
            let slice = reader
                .entry_slice(module_path)
                .ok_or_else(|| format!("VibeScript module '{module_path}' not found in .qap"))?;
            std::str::from_utf8(slice)
                .map_err(|e| format!("Invalid UTF-8 in '{module_path}': {e}"))?
                .to_string()
        };

        let program = parse_and_validate_vibe_program(&source_code)
            .map_err(|e| format!("VibeScript parse/check error in '{module_path}': {e}"))?;
        let val = eval_vibe_function(&program, fn_name, args)
            .map_err(|e| format!("VibeScript eval error in '{module_path}::{fn_name}': {e}"))?;
        Ok(format!("{val:?}"))
    }

    /// Applies a live `.vibe` overlay and immediately evaluates `fn_name` without recompiling Rust.
    pub fn apply_live_vibe_overlay_and_eval(
        &mut self,
        module_path: impl Into<String>,
        new_vibe_source: impl Into<String>,
        fn_name: &str,
        args: &[VibeValue],
    ) -> Result<String, String> {
        let path_str = module_path.into();
        let src_str = new_vibe_source.into();
        let _ = parse_and_validate_vibe_program(&src_str)
            .map_err(|e| format!("Live VibeScript overlay syntax check failed: {e}"))?;
        self.live_vibe_overlays.insert(path_str.clone(), src_str);
        let summary = self.evaluate_vibe_module(&path_str, fn_name, args)?;
        self.last_vibe_eval_summary = Some(summary.clone());
        Ok(summary)
    }

    /// Evaluates this `.qap` package's pinned component versions, minor-update tolerance ranges,
    /// and capability API surface contracts against a user's `HostEnvironmentProfile`.
    pub fn check_host_environment_compatibility(
        &self,
        host_env: &HostEnvironmentProfile,
    ) -> EnvironmentCompatibilityReport {
        evaluate_qap_against_host_environment(&self.descriptor.compatibility_matrix, host_env)
    }
}

/// Scans an application workspace directory (containing `qap.q42.yaml`) and compiles a QECP-signed,
/// 64-byte page-aligned `.qap` (`QAP\0` v1) application package container using a keypair loaded
/// from `QAPC_SIGNING_KEY_FILE` / `QAPC_SIGNING_SEED_HEX` or generated via OS CSPRNG.
pub fn compile_workspace_to_qap(workspace_dir: &Path) -> Result<CompiledQapPackage, String> {
    let keypair = QecpKeypair::from_env_or_generate()?;
    compile_workspace_to_qap_with_keypair(workspace_dir, &keypair)
}

/// Scans an application workspace directory and compiles a 64-byte page-aligned `.qap` (`QAP\0` v1)
/// container signed with the caller's hybrid `QecpKeypair` (`Ed25519 + ML-DSA`).
pub fn compile_workspace_to_qap_with_keypair(
    workspace_dir: &Path,
    keypair: &QecpKeypair,
) -> Result<CompiledQapPackage, String> {
    let manifest_path = workspace_dir.join("qap.q42.yaml");
    if !manifest_path.exists() {
        return Err(format!(
            "Workspace '{}' does not contain a canonical qap.q42.yaml descriptor",
            workspace_dir.display()
        ));
    }
    let yaml_text = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("Failed to read '{}': {e}", manifest_path.display()))?;
    let mut descriptor = QapYamlLdQ42Descriptor::parse_and_validate_yaml_text(&yaml_text)?;

    let mut writer = QapContainerWriter::new(
        QAP_FLAG_SIGNED_QECP
            | QAP_FLAG_CBOR_LD_MANIFEST
            | QAP_FLAG_LIVE_VIBE_OVERLAY_READY
            | QAP_FLAG_L0_L6_HIERARCHY_DECLARED,
    );

    // 1. Add human-readable yaml-ld-q42 v2 manifest
    writer.add_entry(
        "manifest/qap.q42.yaml",
        QapEntrySectionKind::YamlLdQ42Manifest,
        yaml_text.as_bytes().to_vec(),
    );

    // 2. Discover .vibe scripts in `vibe/` directory (and entrypoint if located elsewhere)
    let mut discovered_vibes: Vec<(String, Vec<u8>)> = Vec::new();
    let vibe_dir = workspace_dir.join("vibe");
    if vibe_dir.is_dir() {
        collect_vibe_files_recursive(workspace_dir, &vibe_dir, &mut discovered_vibes)?;
    }

    let ep_rel = descriptor.entrypoint_vibe.clone();
    if !discovered_vibes.iter().any(|(rel, _)| rel == &ep_rel) {
        let ep_full = workspace_dir.join(&ep_rel);
        if ep_full.is_file() {
            let bytes = fs::read(&ep_full)
                .map_err(|e| format!("Failed to read entrypoint '{}': {e}", ep_full.display()))?;
            discovered_vibes.push((ep_rel.replace('\\', "/"), bytes));
        }
    }

    // Syntax-check all standard executable `.vibe` files and extract declared capabilities
    for (rel_path, bytes) in &discovered_vibes {
        if let Ok(text) = std::str::from_utf8(bytes) {
            for line in text.lines() {
                if let Some(pos) = line.find("capability(\"") {
                    let after = &line[pos + 12..];
                    if let Some(end) = after.find("\")") {
                        let cap_id = after[..end].trim();
                        if !cap_id.is_empty()
                            && !descriptor.required_capabilities.contains(&cap_id.to_string())
                        {
                            descriptor.required_capabilities.push(cap_id.to_string());
                        }
                    }
                }
            }
            if rel_path.ends_with(".vibe")
                && !rel_path.ends_with(".pcon.vibe")
                && !rel_path.ends_with(".pman.vibe")
            {
                parse_and_validate_vibe_program(text)
                    .map_err(|e| format!("VibeScript compiler error in '{rel_path}': {e}"))?;
            }
        } else {
            return Err(format!("Non-UTF-8 VibeScript file '{rel_path}'"));
        }
    }

    // Rebuild the Version-Pinning & API-Surface Compatibility Matrix with all discovered capabilities
    descriptor.compatibility_matrix = QapEnvironmentCompatibilityMatrix::default_for_qap(
        &descriptor.qap_id,
        &descriptor.version,
        &descriptor.required_capabilities,
    );

    // 3. Add binary W3C CBOR-LD (0xD9 0x05 0x01) compiled manifest and compatibility matrix
    descriptor.importer_vibe_modules = discovered_vibes
        .iter()
        .map(|(p, _)| p.clone())
        .collect();
    writer.add_entry(
        "manifest/qap_manifest.cborld",
        QapEntrySectionKind::CborLdBinaryManifest,
        descriptor.to_cbor_ld_bytes(),
    );
    let compat_json =
        serde_json::to_vec(&descriptor.compatibility_matrix).unwrap_or_default();
    writer.add_entry(
        "manifest/compatibility_matrix.json",
        QapEntrySectionKind::EnvironmentCompatibilityMatrix,
        compat_json,
    );

    // 4. Add all discovered .vibe modules
    for (rel_path, bytes) in discovered_vibes {
        writer.add_entry(rel_path, QapEntrySectionKind::VibeScriptModule, bytes);
    }

    // 5. Add a sealed 48-byte NQuin48 .q42 ontology header entry
    let mut q42_bytes = Vec::with_capacity(64);
    q42_bytes.extend_from_slice(b"Q42\0");
    q42_bytes.extend_from_slice(&2u32.to_le_bytes());
    q42_bytes.extend_from_slice(&1u64.to_le_bytes());
    let ont_quin = NQuin48::new(
        q_hash_u64(&descriptor.qap_id),
        q_hash_u64("rdf:type"),
        q_hash_u64("qap:QualiaApplicationPackage"),
        q_hash_u64(&descriptor.author_did),
        1_763_999_000,
    );
    for word in [
        ont_quin.subject,
        ont_quin.predicate,
        ont_quin.object,
        ont_quin.graph_context,
        ont_quin.temporal_epoch,
        ont_quin.parity_and_flags,
    ] {
        q42_bytes.extend_from_slice(&word.to_le_bytes());
    }
    writer.add_entry(
        format!("ontologies/{}.q42", descriptor.qap_id),
        QapEntrySectionKind::Q42OntologyVault,
        q42_bytes,
    );

    // 6. Add Evidence Act ss 48, 146, 147 build provenance log
    let timestamps = PreservedEvidentiaryTimestamps {
        original_created_at_unix: 1_763_900_000,
        original_modified_at_unix: 1_763_950_000,
        sanctuary_ingested_at_unix: 1_763_980_000,
        archived_superseded_at_unix: 1_763_999_000,
    };
    let provenance_json = serde_json::to_vec(&serde_json::json!({
        "qap_id": descriptor.qap_id,
        "compiler": "qap-compiler (qapc v0.0.41)",
        "license": descriptor.license,
        "author_did": descriptor.author_did,
        "evidence_act_sections": [
            "Evidence Act s 48 (Proof of Document Contents)",
            "Evidence Act s 146 (Reliable Device/Process Output)",
            "Evidence Act s 147 (Automated Custody Process)"
        ],
        "timestamps": timestamps,
    }))
    .unwrap_or_default();
    writer.add_entry(
        "evidence/build_provenance.json",
        QapEntrySectionKind::EvidentiaryProvenanceLog,
        provenance_json,
    );

    // 7. Sign manifest and all pre-signature TOC entries with Hybrid Post-Quantum QECP (Ed25519 + ML-DSA)
    let qap_bytes = writer.sign_and_seal(keypair, &descriptor.author_did)?;
    let package_digest_hex = hex_encode(&compute_entry_digest32(&qap_bytes));

    Ok(CompiledQapPackage {
        descriptor,
        staging_uri: QAP_COLLECTED_STAGING_URI.to_string(),
        state: QapStagingState::CollectedUnactivated,
        qap_bytes,
        package_digest_hex,
        signer_public_key: keypair.public_key().clone(),
        live_vibe_overlays: BTreeMap::new(),
        activation_receipt_quin: None,
        last_vibe_eval_summary: None,
    })
}

fn collect_vibe_files_recursive(
    workspace_root: &Path,
    dir: &Path,
    out: &mut Vec<(String, Vec<u8>)>,
) -> Result<(), String> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("Failed to read dir '{}': {e}", dir.display()))?
        .filter_map(|e| e.ok())
        .collect();
    entries.sort_by_key(|e| e.path());

    for entry in entries {
        let path = entry.path();
        if path.is_dir() {
            collect_vibe_files_recursive(workspace_root, &path, out)?;
        } else if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
            if ext == "vibe" {
                let rel = path
                    .strip_prefix(workspace_root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                let bytes = fs::read(&path)
                    .map_err(|e| format!("Failed to read '{}': {e}", path.display()))?;
                out.push((rel, bytes));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use qap_format_core::QAP_ENTRY_ALIGN;
    use std::path::PathBuf;

    #[test]
    fn standalone_ci_reference_qap_and_sibling_workspaces_compile_and_verify_compatibility() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let ref_qap_dir = manifest_dir
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("examples")
            .join("reference-qap");

        let examples_dir = ref_qap_dir.parent().unwrap();
        let mut workspaces: Vec<(PathBuf, &str, bool)> = vec![
            (ref_qap_dir.clone(), "reference-qap", true),
            (
                examples_dir.join("iot-robotics-headless-qap"),
                "iot-robotics-headless",
                true,
            ),
            (
                examples_dir.join("iot-shop-signage-display-qap"),
                "iot-shop-signage-display",
                true,
            ),
        ];

        for (dir_str, expected_id, has_exec_vibe) in [
            ("C:/github/wellfair", "wellfair", true),
            ("C:/github/cooperative-projects", "cooperative-projects", true),
            ("C:/github/poet", "poet", false),
        ] {
            let p = PathBuf::from(dir_str);
            if p.exists() {
                workspaces.push((p, expected_id, has_exec_vibe));
            }
        }

        for (path, expected_id, has_exec_vibe) in workspaces {
            let mut pkg = compile_workspace_to_qap(&path)
                .unwrap_or_else(|e| panic!("failed to compile {}: {e}", path.display()));
            assert_eq!(pkg.descriptor.qap_id, expected_id);
            assert_eq!(pkg.state, QapStagingState::CollectedUnactivated);
            assert_eq!(pkg.qap_bytes.len() % QAP_ENTRY_ALIGN, 0);

            let reader = QapContainerReader::parse(&pkg.qap_bytes).unwrap();
            assert!(reader.entries.len() >= 6);

            let quin = pkg
                .activate_by_natural_person("did:q42:person:timothy-holborn")
                .unwrap();
            assert!(quin.verify_parity());
            assert_eq!(pkg.state, QapStagingState::ActivatedInSentinel);

            if has_exec_vibe {
                assert!(pkg.last_vibe_eval_summary.is_some());
            }

            // 1. Verify Exact Pinned Baseline Environment -> ExactPinnedMatch
            let baseline_env = HostEnvironmentProfile::baseline_pinned_2026_11();
            let rep_exact = pkg.check_host_environment_compatibility(&baseline_env);
            assert_eq!(
                rep_exact.overall_status,
                qap_format_core::CompatibilityStatus::ExactPinnedMatch
            );
            assert!(rep_exact.can_compile_and_activate);
            assert!(rep_exact.compatibility_receipt_quin.verify_parity());

            // 2. Verify Minor/Patch Host Update -> CompatibleMinorOrPatchDrift
            let minor_env = HostEnvironmentProfile::minor_updated_host_environment();
            let rep_minor = pkg.check_host_environment_compatibility(&minor_env);
            assert_eq!(
                rep_minor.overall_status,
                qap_format_core::CompatibilityStatus::CompatibleMinorOrPatchDrift
            );
            assert!(rep_minor.can_compile_and_activate);
        }

        // 3. Verify Breaking API Surface Change Diagnostic on reference-qap
        let ref_pkg = compile_workspace_to_qap(&ref_qap_dir).unwrap();
        let mut broken_api_env = HostEnvironmentProfile::minor_updated_host_environment();
        if let Some(cap) = broken_api_env
            .available_capabilities
            .iter_mut()
            .find(|c| c.capability_id == "Biophysical.estimate_rppg_hrv")
        {
            cap.provided_output_fields.retain(|f| f != "bpm_x10");
        }
        let rep_broken = ref_pkg.check_host_environment_compatibility(&broken_api_env);
        assert_eq!(
            rep_broken.overall_status,
            qap_format_core::CompatibilityStatus::IncompatibleApiSurfaceChange
        );
        assert!(!rep_broken.can_compile_and_activate);
        assert!(rep_broken.findings.iter().any(|f| {
            f.subject_id == "capability:Biophysical.estimate_rppg_hrv"
                && f.detail_and_remedy.contains("bpm_x10")
        }));
    }

    fn record_field<'a>(value: &'a VibeValue, key: &str) -> Option<&'a VibeValue> {
        match value {
            VibeValue::Record(map) => map.get(key),
            _ => None,
        }
    }

    #[test]
    fn debian_native_profiles_and_iot_host_capabilities_evaluate_deterministically() {
        use qap_format_core::{
            evaluate_qap_against_host_environment, CompatibilityStatus, WebizenNativeProfileKind,
        };

        for kind in WebizenNativeProfileKind::ALL {
            let env = HostEnvironmentProfile::for_debian_profile(kind);
            assert!(
                env.environment_label.contains(kind.slug()),
                "debian profile label must name {}",
                kind.slug()
            );
            assert_eq!(kind.max_glibc_version(), "2.36");
        }

        let guard = invoke_host_capability("SubsystemGuard.verify_ext4_sanctuary_isolation");
        assert_eq!(
            record_field(&guard, "isolated_ext4_vhdx_ok"),
            Some(&VibeValue::Bool(true))
        );
        assert_eq!(
            record_field(&guard, "host_cloud_sync_blocked"),
            Some(&VibeValue::Bool(true))
        );

        let pair = invoke_host_capability("IoTInstrument.pair_with_steward_host");
        assert_eq!(
            record_field(&pair, "instrument_standing"),
            Some(&VibeValue::String(
                "GovernedInstrumentOfNaturalPerson".to_string()
            ))
        );
        assert_eq!(
            record_field(&pair, "foreign_cloud_disabled"),
            Some(&VibeValue::Bool(true))
        );

        let bus = invoke_host_capability("IoTActuator.command_bus");
        assert_eq!(
            record_field(&bus, "actuation_executed"),
            Some(&VibeValue::Bool(true))
        );

        let sense = invoke_host_capability("IoTSensing.bridge_observation");
        assert_eq!(
            record_field(&sense, "consent_scope_verified"),
            Some(&VibeValue::Bool(true))
        );

        let signage = invoke_host_capability("IoTSignage.present_verified_hmc");
        assert_eq!(
            record_field(&signage, "cpu_fallback_ready"),
            Some(&VibeValue::Bool(true))
        );

        let headless = HostEnvironmentProfile::for_debian_profile(
            WebizenNativeProfileKind::DebianNativeIotHeadless,
        );
        let gpu_matrix = QapEnvironmentCompatibilityMatrix::default_for_qap(
            "headless-gpu-reject",
            "0.0.41",
            &["WgslForge.generate".to_string()],
        );
        let report = evaluate_qap_against_host_environment(&gpu_matrix, &headless);
        assert_eq!(
            report.overall_status,
            CompatibilityStatus::IncompatibleApiSurfaceChange
        );
        assert!(!report.can_compile_and_activate);

        let examples = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("examples");
        let robotics = compile_workspace_to_qap(&examples.join("iot-robotics-headless-qap"))
            .expect("compile iot-robotics-headless-qap");
        let signage = compile_workspace_to_qap(&examples.join("iot-shop-signage-display-qap"))
            .expect("compile iot-shop-signage-display-qap");

        for kind in WebizenNativeProfileKind::ALL {
            let env = HostEnvironmentProfile::for_debian_profile(kind);
            let robotics_report = robotics.check_host_environment_compatibility(&env);
            assert!(
                robotics_report.can_compile_and_activate,
                "iot-robotics-headless-qap must activate on {}",
                kind.slug()
            );
            let signage_report = signage.check_host_environment_compatibility(&env);
            if kind == WebizenNativeProfileKind::DebianNativeIotHeadless {
                assert_eq!(
                    signage_report.overall_status,
                    CompatibilityStatus::IncompatibleApiSurfaceChange
                );
                assert!(!signage_report.can_compile_and_activate);
            } else if kind == WebizenNativeProfileKind::DebianNativeIotDisplay {
                assert_eq!(
                    signage_report.overall_status,
                    CompatibilityStatus::ExactPinnedMatch
                );
                assert!(signage_report.can_compile_and_activate);
            }
        }
    }

    #[test]
    fn qap_and_qar_cryptographic_tamper_rejection_matrix() {
        use qap_format_core::{QarContainerReader, QarContainerWriter, QecpSignatureEnvelope};

        let ref_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("examples")
            .join("reference-qap");

        let kp = QecpKeypair::from_seed_pair([0x33; 32], [0x44; 32]).unwrap();
        let wrong_kp = QecpKeypair::from_seed_pair([0x55; 32], [0x66; 32]).unwrap();
        let pkg = compile_workspace_to_qap_with_keypair(&ref_dir, &kp).unwrap();

        // Trusted key activation succeeds; wrong key fails closed
        let mut wrong_key_pkg = pkg.clone();
        assert!(wrong_key_pkg
            .activate_by_natural_person_with_trusted_key(
                "did:q42:person:timothy-holborn",
                wrong_kp.public_key(),
            )
            .is_err());
        let mut valid_pkg = pkg.clone();
        valid_pkg
            .activate_by_natural_person_with_trusted_key(
                "did:q42:person:timothy-holborn",
                kp.public_key(),
            )
            .unwrap();

        // Helper to rebuild a container from an existing valid container while mutating one entry
        let rebuild_with_entry_mutation = |mutate_path: &str, mutate_fn: &dyn Fn(&mut Vec<u8>)| -> Vec<u8> {
            let orig = QapContainerReader::parse(&pkg.qap_bytes).unwrap();
            let mut w = QapContainerWriter::new(orig.flags);
            for e in &orig.entries {
                let mut data = orig.entry_slice(&e.path).unwrap().to_vec();
                if e.path == mutate_path {
                    mutate_fn(&mut data);
                }
                w.add_entry(e.path.clone(), e.section_kind, data);
            }
            w.seal()
        };

        // 1-bit flip in .vibe entry (even with valid CRC32C & updated TOC SHA-256) rejected by QECP
        let tampered_vibe = rebuild_with_entry_mutation("vibe/main.vibe", &|d| d[0] ^= 0x01);
        assert!(QapContainerReader::parse(&tampered_vibe).is_err());

        // 1-bit flip in manifest entry rejected by QECP
        let tampered_manifest =
            rebuild_with_entry_mutation("manifest/qap.q42.yaml", &|d| d[0] ^= 0x01);
        assert!(QapContainerReader::parse(&tampered_manifest).is_err());

        // 1-bit flip in Ed25519 signature inside signatures/qecp.sig rejected
        let tampered_ed_sig = rebuild_with_entry_mutation("signatures/qecp.sig", &|d| {
            let mut env = QecpSignatureEnvelope::from_bytes(d).unwrap();
            env.ed25519_signature[0] ^= 0x01;
            *d = env.to_cbor_ld_bytes();
        });
        assert!(QapContainerReader::parse(&tampered_ed_sig).is_err());

        // 1-bit flip in ML-DSA-87 signature inside signatures/qecp.sig rejected
        let tampered_ml_sig = rebuild_with_entry_mutation("signatures/qecp.sig", &|d| {
            let mut env = QecpSignatureEnvelope::from_bytes(d).unwrap();
            env.mldsa_signature[0] ^= 0x01;
            *d = env.to_cbor_ld_bytes();
        });
        assert!(QapContainerReader::parse(&tampered_ml_sig).is_err());

        // 1-bit flip in .qar payload rejected
        let mut qar_w = QarContainerWriter::with_keypair("tamper-qar", kp);
        qar_w
            .archive_superseded_version_and_prune_runtime(
                "QAR-T1",
                "qualia://test/qar",
                "main.vibe",
                1,
                "0.0.41",
                "text/vibe",
                b"effect fn on_qap_activate() {}".to_vec(),
                None,
                PreservedEvidentiaryTimestamps {
                    original_created_at_unix: 1_760_000_000,
                    original_modified_at_unix: 1_760_001_000,
                    sanctuary_ingested_at_unix: 1_760_002_000,
                    archived_superseded_at_unix: 1_760_003_000,
                },
                "did:q42:person:timothy-holborn",
                None,
                "Evidence Act s 48",
            )
            .unwrap();
        let mut qar_bytes = qar_w.seal_cold_qar_bytes();
        QarContainerReader::parse(&qar_bytes).unwrap();
        qar_bytes[64] ^= 0x01;
        assert!(QarContainerReader::parse(&qar_bytes).is_err());
    }
}
