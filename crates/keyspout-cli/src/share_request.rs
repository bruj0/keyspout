//! The Operator-side sharing commands: public catalog and enrollment, signed
//! Share Requests, explicit status polling and verified fetch.
//!
//! These commands run as the Operator and never open the protected store for
//! secret values. Catalog reads only the public plaintext index and public
//! enrollments; request signs with the agent-held Ed25519 key; status and
//! fetch read the Keyspout-owned response tree through its explicit ACL.

use std::fs;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use keyspout_core::agent;
use keyspout_core::share::{
    self, AgentEnrollment, DecisionOutcome, ShareDecision, ShareRequest, SignedShareDecision,
    SignedShareRequest,
};
use keyspout_core::token::{self, Token};
use keyspout_core::vault::Vault;
use serde_json::{Value, json};

use crate::agent_key;
use crate::names;
use crate::ops::{self, KspError, now};
use crate::password_input::{self, PasswordFailure};
use crate::protected;
use crate::share::parse_duration;
use crate::share_exchange::{Exchange, valid_request_id};

pub fn operator_home(discovery: &protected::Discovery) -> Result<PathBuf, KspError> {
    let account = protected::lookup_account(&discovery.binding.operator_account)?;
    if account.uid != discovery.binding.operator_uid {
        return Err(KspError::Usage(
            "the bound Operator account UID does not match the OS account record".into(),
        ));
    }
    Ok(account.home)
}

fn require_operator(discovery: &protected::Discovery) -> Result<(), KspError> {
    if !discovery.is_operator() {
        return Err(KspError::Usage(
            "this command runs as the Operator account".into(),
        ));
    }
    Ok(())
}

fn require_keyspout(discovery: &protected::Discovery) -> Result<(), KspError> {
    if !discovery.is_keyspout() {
        return Err(KspError::Usage(
            "this command runs as the Keyspout app (keyspout)".into(),
        ));
    }
    Ok(())
}

/// Any local account may list public secret names and enrolled agent
/// fingerprints. It never shows a value, a Record or a private key.
pub fn catalog(discovery: &protected::Discovery, json: bool) -> Result<i32, KspError> {
    let store = discovery.store.clone();
    let names_out = names::read_catalog_index(&store, discovery.binding.keyspout_uid)?;
    let enrollments = store.list_agent_enrollments()?;
    let secrets: Vec<&str> = names_out.keys().map(|s| s.as_str()).collect();
    if json {
        ops::emit(
            true,
            json!({
                "ok": true,
                "mode": "protected",
                "secrets": secrets,
                "agents": enrollments,
            }),
        );
    } else if secrets.is_empty() && enrollments.is_empty() {
        println!("No public secret names or enrolled agents yet.");
    } else {
        println!("Public secret names (no values):");
        if secrets.is_empty() {
            println!("  (none)");
        }
        for name in secrets {
            println!("  {name}");
        }
        println!("Enrolled agents (public keys only):");
        if enrollments.is_empty() {
            println!("  (none)");
        }
        for agent in &enrollments {
            println!(
                "  {}  recipient key {} fingerprint {}  request key {} fingerprint {}",
                agent.name,
                agent.recipient_key_id,
                agent.recipient_fingerprint,
                agent.request_key_id,
                agent.request_fingerprint
            );
        }
    }
    Ok(0)
}

/// Operator: list local agents with public-only metadata and the enrollment
/// state derived from this Operator's request tree and the public enrollments.
/// Private key bytes are never read into the result.
pub fn list_operator_agents(discovery: &protected::Discovery, json: bool) -> Result<i32, KspError> {
    require_operator(discovery)?;
    let home = operator_home(discovery)?;
    let locals = agent_key::list_local(&home)?;
    let enrolled = discovery.store.list_agent_enrollments()?;
    let exchange = Exchange::for_discovery(discovery);
    let mut rows = Vec::with_capacity(locals.len());
    for local in &locals {
        let approved = enrolled.iter().find(|e| e.name == local.name);
        let pending = exchange.read_own_enrollment_request(&local.name)?.is_some();
        let state = match approved {
            Some(e)
                if e.recipient_public == local.enrollment.recipient_public
                    && e.request_public == local.enrollment.request_public =>
            {
                "approved"
            }
            Some(_) => "mismatch",
            None if pending => "pending",
            None => "ready",
        };
        rows.push(json!({
            "name": local.name,
            "state": state,
            "approved": approved.is_some(),
            "enrollment_request": pending,
            "created_at": local.enrollment.created_at,
            "recipient_key_id": local.enrollment.recipient_key_id,
            "recipient_fingerprint": local.enrollment.recipient_fingerprint,
            "request_key_id": local.enrollment.request_key_id,
            "request_fingerprint": local.enrollment.request_fingerprint,
        }));
    }
    if json {
        ops::emit(
            true,
            json!({
                "ok": true,
                "mode": "protected",
                "role": "operator",
                "agents": rows,
            }),
        );
    } else if rows.is_empty() {
        println!("No agents yet. Enroll one with `ksp agent enroll <name>`.");
    } else {
        println!("{:<24} {:<10} RECIPIENT FINGERPRINT", "NAME", "STATE");
        for row in &rows {
            println!(
                "{:<24} {:<10} {}",
                row["name"].as_str().unwrap_or(""),
                row["state"].as_str().unwrap_or(""),
                row["recipient_fingerprint"].as_str().unwrap_or("")
            );
        }
    }
    Ok(0)
}

/// Operator: list this account's own signed requests after a restart, with a
/// verified status and fetched-token path. No private record or unenrolled
/// agent directory is read.
pub fn list_own_requests(
    discovery: &protected::Discovery,
    agent_filter: Option<&str>,
    json: bool,
) -> Result<i32, KspError> {
    require_operator(discovery)?;
    let home = operator_home(discovery)?;
    let locals = agent_key::list_local(&home)?;
    let local_names: Vec<String> = locals.iter().map(|l| l.name.clone()).collect();
    if let Some(name) = agent_filter {
        if !agent::valid_name(name) {
            return Err(KspError::Usage(format!(
                "'{name}' is not a valid agent name"
            )));
        }
        if !local_names.iter().any(|local| local == name) {
            return Err(KspError::Usage(format!(
                "no local agent named '{name}'; run `ksp agent enroll {name}` first"
            )));
        }
    }
    let exchange = Exchange::for_discovery(discovery);
    let entries = exchange.list_own_request_entries(agent_filter)?;
    let now_secs = now();
    let mut rows = Vec::new();
    for (agent_name, request_id) in entries {
        if !local_names.iter().any(|local| local == &agent_name) {
            continue;
        }
        let request_bytes =
            exchange.read_own_request_file(&agent_name, &format!("{request_id}.json"))?;
        let signed = parse_request_file(&request_bytes, &request_id, &agent_name)?;
        let outcome = evaluate_status(discovery, &exchange, &agent_name, &request_id, now_secs)?;
        let request = &signed.request;
        let digest = signed
            .digest()
            .map_err(|e| KspError::Format(e.to_string()))?;
        let fetched_path =
            agent_key::fetched_request_dir(&home, &agent_name, &request_id)?.join("token.ksp");
        let fetched = fs::symlink_metadata(&fetched_path)
            .map(|meta| meta.is_file() && !meta.file_type().is_symlink())
            .unwrap_or(false);
        let mut row = json!({
            "request_id": request_id,
            "agent": agent_name,
            "secret_name": request.secret_name,
            "status": outcome.label(),
            "created_at": request.created_at,
            "expires_at": request.expires_at,
            "uses": request.uses,
            "request_digest": digest,
            "recipient_key_id": request.recipient_key_id,
            "recipient_fingerprint": request.recipient_fingerprint,
            "request_key_id": request.request_key_id,
            "request_fingerprint": request.request_fingerprint,
            "fetched": fetched,
            "token": if fetched {
                json!(fetched_path)
            } else {
                Value::Null
            },
            "decided_at": Value::Null,
            "share_ref": Value::Null,
            "reference": Value::Null,
        });
        match &outcome {
            StatusOutcome::Approved {
                decision,
                token_path: _,
                reference,
            } => {
                row["decided_at"] = json!(decision.decision.decided_at);
                row["share_ref"] = json!(decision.decision.share_id);
                row["reference"] = json!(reference);
            }
            StatusOutcome::Denied { decision } => {
                row["decided_at"] = json!(decision.decision.decided_at);
            }
            StatusOutcome::Expired { decision } => {
                if let Some(decision) = decision {
                    row["decided_at"] = json!(decision.decision.decided_at);
                }
            }
            StatusOutcome::Pending => {}
        }
        row["next"] = json!(match (row["status"].as_str(), fetched) {
            (Some("pending"), _) => {
                "wait for the Keyspout app to review and approve this request, then refresh status"
            }
            (Some("approved"), true) => "run the fetched token with the selected command",
            (Some("approved"), false) => {
                "fetch the approved token into the agent private directory"
            }
            _ => "create a new signed request",
        });
        rows.push(row);
    }
    if json {
        ops::emit(
            true,
            json!({
                "ok": true,
                "mode": "protected",
                "role": "operator",
                "requests": rows,
                "checked_at": now_secs,
            }),
        );
    } else if rows.is_empty() {
        println!("No signed requests yet. Create one with `ksp share request NAME --agent AGENT`.");
    } else {
        println!(
            "{:<34} {:<24} {:<12} {:<10}",
            "REQUEST", "SECRET", "STATE", "FETCHED"
        );
        for row in &rows {
            println!(
                "{:<34} {:<24} {:<12} {:<10}",
                row["request_id"].as_str().unwrap_or(""),
                row["secret_name"].as_str().unwrap_or(""),
                row["status"].as_str().unwrap_or(""),
                if row["fetched"].as_bool().unwrap_or(false) {
                    "yes"
                } else {
                    "no"
                }
            );
        }
    }
    Ok(0)
}

/// Operator: generate/load the agent's private keys in the Operator home and
/// publish only the public enrollment request in the exchange.
pub fn enroll_operator(
    discovery: &protected::Discovery,
    name: &str,
    json: bool,
) -> Result<i32, KspError> {
    require_operator(discovery)?;
    let home = operator_home(discovery)?;
    let now_secs = now();
    let keys = agent_key::load_or_create(&home, name, now_secs)?;
    let enrollment = keys.enrollment(now_secs)?;
    let exchange = Exchange::for_discovery(discovery);
    let bytes =
        serde_json::to_vec_pretty(&enrollment).map_err(|e| KspError::Format(e.to_string()))?;
    let path = exchange.write_enrollment_request(name, &bytes)?;
    if json {
        ops::emit(
            true,
            json!({
                "ok": true,
                "name": name,
                "enrollment_request": path,
                "enrollment": enrollment,
                "private_key_directory": agent_key::agent_dir(&home, name)?,
                "next": format!("run `ksp agent approve {name}` as the Keyspout app account"),
            }),
        );
    } else {
        println!("Agent '{name}' keys are in the Operator home (private, mode 0600).");
        println!("Enrollment request written to {}", path.display());
        println!(
            "Recipient key id {} (fingerprint {})",
            enrollment.recipient_key_id, enrollment.recipient_fingerprint
        );
        println!(
            "Request-signing key id {} (fingerprint {})",
            enrollment.request_key_id, enrollment.request_fingerprint
        );
        println!(
            "Run `ksp agent approve {name}` as the Keyspout app account to enroll the public keys."
        );
    }
    Ok(0)
}

/// Keyspout: enroll the public keys from the Operator's enrollment request.
fn parse_enrollment(name: &str, bytes: &[u8]) -> Result<AgentEnrollment, KspError> {
    let enrollment: AgentEnrollment = serde_json::from_slice(bytes)
        .map_err(|e| KspError::Format(format!("enrollment request is not valid: {e}")))?;
    enrollment
        .validate()
        .map_err(|e| KspError::Format(e.to_string()))?;
    if enrollment.name != name {
        return Err(KspError::Usage(
            "the enrollment request names another agent".into(),
        ));
    }
    Ok(enrollment)
}

/// Read only validated public requests. The exchange retains files after approval.
pub fn pending_enrollments(discovery: &protected::Discovery, json: bool) -> Result<i32, KspError> {
    require_keyspout(discovery)?;
    let store = discovery.validate_for_keyspout()?;
    let exchange = Exchange::for_discovery(discovery);
    let mut pending = Vec::new();
    for name in exchange.request_agents()? {
        let Some(bytes) = exchange.read_enrollment_request(&name)? else {
            continue;
        };
        let request = parse_enrollment(&name, &bytes)?;
        let current = store.read_agent_enrollment(&name)?;
        if let Some(existing) = &current
            && existing.recipient_public == request.recipient_public
            && existing.request_public == request.request_public
        {
            continue;
        }
        let digest = request
            .review_digest()
            .map_err(|e| KspError::Format(e.to_string()))?;
        pending.push(json!({
            "name":name, "created_at":request.created_at, "review_digest":digest,
            "recipient_fingerprint":request.recipient_fingerprint,
            "request_fingerprint":request.request_fingerprint,
            "current":current.map(|a|json!({"recipient_fingerprint":a.recipient_fingerprint,"request_fingerprint":a.request_fingerprint})),
        }));
    }
    if json {
        ops::emit(true, json!({"pending":pending}));
    } else {
        for row in pending {
            println!(
                "{}  recipient {}  request {}  review {}  {}",
                row["name"],
                row["recipient_fingerprint"],
                row["request_fingerprint"],
                row["review_digest"],
                if row["current"].is_null() {
                    "pending"
                } else {
                    "key mismatch"
                }
            );
        }
    }
    Ok(0)
}

pub fn approve_enrollment(
    discovery: &protected::Discovery,
    name: &str,
    reviewed: Option<&str>,
    json: bool,
) -> Result<i32, KspError> {
    require_keyspout(discovery)?;
    let store = discovery.validate_for_keyspout()?;
    if !agent::valid_name(name) {
        return Err(KspError::Usage("invalid agent name".into()));
    }
    let exchange = Exchange::for_discovery(discovery);
    let bytes = exchange.read_enrollment_request(name)?.ok_or_else(|| {
        KspError::Usage(format!(
            "no enrollment request for '{name}'; run `ksp agent enroll {name}` as the Operator first"
        ))
    })?;
    let enrollment = parse_enrollment(name, &bytes)?;
    if let Some(expected) = reviewed
        && enrollment
            .review_digest()
            .map_err(|e| KspError::Format(e.to_string()))?
            != expected
    {
        return Err(KspError::Usage(
            "enrollment changed after review; refresh and compare both fingerprints again".into(),
        ));
    }
    let _lock = store.lock()?;
    if let Some(existing) = store.read_agent_enrollment(name)? {
        if existing == enrollment {
            if json {
                ops::emit(
                    true,
                    json!({"ok": true, "name": name, "enrollment": enrollment, "unchanged": true}),
                );
            } else {
                println!("Agent '{name}' is already enrolled with these public keys.");
            }
            return Ok(0);
        }
        return Err(KspError::Usage(format!(
            "agent '{name}' is already enrolled with different keys; remove it first with `ksp agent rm {name}` so its outstanding shares are disabled, then approve again"
        )));
    }
    store.write_agent_enrollment(&enrollment)?;
    store.validate_protected_tree()?;
    if json {
        ops::emit(
            true,
            json!({"ok": true, "name": name, "enrollment": enrollment, "unchanged": false}),
        );
    } else {
        println!("Enrolled agent '{name}' with public keys only.");
        println!(
            "Recipient key id {} (fingerprint {})",
            enrollment.recipient_key_id, enrollment.recipient_fingerprint
        );
        println!(
            "Request-signing key id {} (fingerprint {})",
            enrollment.request_key_id, enrollment.request_fingerprint
        );
        println!("No private key was received or stored by the Keyspout app.");
    }
    Ok(0)
}

/// Operator: create a signed Share Request for one named secret. No token is
/// created and no value is read.
#[allow(clippy::too_many_arguments)]
pub fn request(
    discovery: &protected::Discovery,
    secret_name: &str,
    agent_name: &str,
    duration: &str,
    uses: u32,
    json: bool,
) -> Result<i32, KspError> {
    require_operator(discovery)?;
    if !keyspout_store::valid_secret_name(secret_name) {
        return Err(KspError::Usage(format!(
            "'{secret_name}' is not a valid secret name"
        )));
    }
    if !agent::valid_name(agent_name) {
        return Err(KspError::Usage(format!(
            "'{agent_name}' is not a valid agent name"
        )));
    }
    if uses == 0 {
        return Err(KspError::Usage(
            "the requested use count must be positive".into(),
        ));
    }
    let duration_secs = parse_duration(duration)?;
    let now_secs = now();
    let expires_at = now_secs.saturating_add(duration_secs);
    if now_secs > 1_000_000_000_000 {
        return Err(KspError::Usage("the clock is not plausible".into()));
    }
    let home = operator_home(discovery)?;
    let keys = agent_key::load_or_create(&home, agent_name, now_secs)?;
    let request_id =
        keyspout_core::crypto::random_hex(16).map_err(|e| KspError::Format(e.to_string()))?;
    let nonce =
        keyspout_core::crypto::random_hex(16).map_err(|e| KspError::Format(e.to_string()))?;
    let share_request = ShareRequest::new(
        request_id.clone(),
        nonce,
        now_secs,
        expires_at,
        uses,
        secret_name,
        agent_name,
        keys.recipient_public(),
        keys.request_public(),
    )
    .map_err(|e| KspError::Usage(e.to_string()))?;
    let signed = SignedShareRequest::sign_with_key_file(share_request, &keys.request_file)
        .map_err(|e| KspError::Usage(e.to_string()))?;
    let digest = signed
        .digest()
        .map_err(|e| KspError::Usage(e.to_string()))?;
    let bytes = signed
        .encode()
        .map_err(|e| KspError::Usage(e.to_string()))?;
    let exchange = Exchange::for_discovery(discovery);
    let path =
        exchange.write_request_file(agent_name, &format!("{request_id}.json"), bytes.as_bytes())?;
    let request = &signed.request;
    if json {
        ops::emit(
            true,
            json!({
                "ok": true,
                "mode": "protected",
                "request_id": request_id,
                "request_digest": digest,
                "path": path,
                "secret_name": request.secret_name,
                "agent": agent_name,
                "expires_at": expires_at,
                "uses": uses,
                "recipient_key_id": request.recipient_key_id,
                "recipient_fingerprint": request.recipient_fingerprint,
                "request_key_id": request.request_key_id,
                "request_fingerprint": request.request_fingerprint,
            }),
        );
    } else {
        println!(
            "Share request {request_id} created for '{secret_name}' and agent '{agent_name}'."
        );
        println!("Request file: {}", path.display());
        println!("Digest: {digest}");
        println!("Expires at {expires_at}; uses: {uses}. No token exists yet.");
        println!(
            "The Operator switches to the keyspout account and runs: ksp share requests, ksp share review {request_id}, ksp share approve {request_id}"
        );
    }
    Ok(0)
}

/// Parse and verify a stored signed request, checking it names this id/agent.
pub fn parse_request_file(
    bytes: &[u8],
    expected_id: &str,
    expected_agent: &str,
) -> Result<SignedShareRequest, KspError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| KspError::Format("the request file is not UTF-8".into()))?;
    if text.len() > 64 * 1024 {
        return Err(KspError::Usage("the request file is too large".into()));
    }
    let signed: SignedShareRequest = serde_json::from_str(text)
        .map_err(|e| KspError::Format(format!("the request file is not valid: {e}")))?;
    signed
        .verify()
        .map_err(|e| KspError::Usage(format!("the request signature is not valid: {e}")))?;
    if signed.request.request_id != expected_id || signed.request.agent_name != expected_agent {
        return Err(KspError::Usage(
            "the request file does not match its directory and file name".into(),
        ));
    }
    Ok(signed)
}

/// Keyspout: locate one request id across the Operator request tree. Two
/// files for one id are refused rather than guessed.
pub fn locate_request_entry(
    exchange: &Exchange,
    request_id: &str,
) -> Result<(String, String), KspError> {
    if !valid_request_id(request_id) {
        return Err(KspError::Usage("invalid request id".into()));
    }
    let entries = exchange.list_request_entries()?;
    let matches: Vec<&(String, String)> =
        entries.iter().filter(|(_, id)| id == request_id).collect();
    match matches.as_slice() {
        [] => Err(KspError::Usage(format!(
            "no pending share request with id {request_id}"
        ))),
        [one] => Ok((one.0.clone(), one.1.clone())),
        _ => Err(KspError::Usage(format!(
            "more than one agent directory contains request {request_id}; refuse to choose"
        ))),
    }
}

fn parse_decision_bytes(bytes: &[u8]) -> Result<SignedShareDecision, KspError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| KspError::Format("the decision file is not UTF-8".into()))?;
    if text.len() > 16 * 1024 {
        return Err(KspError::Usage("the decision file is too large".into()));
    }
    let decision: SignedShareDecision = serde_json::from_str(text)
        .map_err(|e| KspError::Format(format!("the decision file is not valid: {e}")))?;
    decision
        .decision
        .validate()
        .map_err(|e| KspError::Format(e.to_string()))?;
    Ok(decision)
}

/// Verify the issuer signature on a decision and its binding to one signed
/// request. Returns the signed decision when every binding matches.
pub fn verify_decision_for_request(
    binding: &keyspout_core::protected::ProtectedBinding,
    signed_request: &SignedShareRequest,
    decision_bytes: &[u8],
) -> Result<SignedShareDecision, KspError> {
    let trusted = protected::trusted_issuer(binding)?;
    let signed = parse_decision_bytes(decision_bytes)?;
    signed
        .verify(&trusted)
        .map_err(|e| KspError::Usage(format!("the decision signature is not valid: {e}")))?;
    let request = &signed_request.request;
    let digest = signed_request
        .digest()
        .map_err(|e| KspError::Format(e.to_string()))?;
    let d = &signed.decision;
    if d.request_id != request.request_id
        || d.request_digest != digest
        || d.secret_name != request.secret_name
        || d.agent_name != request.agent_name
        || d.recipient_key_id != request.recipient_key_id
        || d.recipient_fingerprint != request.recipient_fingerprint
    {
        return Err(KspError::Usage(
            "the signed decision does not match the signed request".into(),
        ));
    }
    Ok(signed)
}

/// Verify a response token against its approved decision and request. Checks
/// the issuer signature, recipient binding, digest and lifetime, returning
/// the parsed token and its verified Share Reference.
pub fn verify_token_for_request(
    binding: &keyspout_core::protected::ProtectedBinding,
    signed_request: &SignedShareRequest,
    decision: &ShareDecision,
    token_bytes: &[u8],
    now_secs: u64,
) -> Result<(Token, String), KspError> {
    if decision.outcome != DecisionOutcome::Approved {
        return Err(KspError::Usage(
            "the decision did not approve a token".into(),
        ));
    }
    let text = std::str::from_utf8(token_bytes)
        .map_err(|_| KspError::Format("the token file is not UTF-8".into()))?;
    if text.len() > 64 * 1024 {
        return Err(KspError::Usage("the token file is too large".into()));
    }
    let token: Token = serde_json::from_str(text)
        .map_err(|e| KspError::Format(format!("the token file is not valid: {e}")))?;
    let digest = share::token_digest(&token).map_err(|e| KspError::Format(e.to_string()))?;
    if decision.token_digest.as_deref() != Some(digest.as_str())
        || decision.token_file.as_deref() != Some("token.ksp")
    {
        return Err(KspError::Usage(
            "the token digest does not match the signed decision".into(),
        ));
    }
    let trusted = protected::trusted_issuer(binding)?;
    let header = token::verify_token_header_trusted(&token, &trusted)
        .map_err(|e| KspError::Usage(format!("the token header is not valid: {e}")))?;
    let request = &signed_request.request;
    if header.name != decision.secret_name
        || header.name != request.secret_name
        || header.share_id.as_deref() != Some(decision.share_id.as_str())
        || header.vault_id.as_deref() != Some(binding.vault_id.as_str())
        || header.recipient_key_id.as_deref() != Some(decision.recipient_key_id.as_str())
        || header.recipient != request.recipient_public
        || header.expires_at != decision.share_expires_at
        || header.uses != decision.uses
    {
        return Err(KspError::Usage(
            "the token binding does not match the reviewed decision".into(),
        ));
    }
    if now_secs >= header.expires_at {
        return Err(KspError::Usage("the token has expired".into()));
    }
    if header.share_id.as_deref().map(|s| s.len()) != Some(32) {
        return Err(KspError::Usage("the token has no valid share id".into()));
    }
    let reference = format!("{}.{}", decision.share_id, decision.recipient_key_id);
    Ok((token, reference))
}

#[derive(Debug)]
pub enum StatusOutcome {
    Pending,
    Approved {
        decision: Box<SignedShareDecision>,
        token_path: PathBuf,
        reference: String,
    },
    Denied {
        decision: Box<SignedShareDecision>,
    },
    Expired {
        decision: Option<Box<SignedShareDecision>>,
    },
}

impl StatusOutcome {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved { .. } => "approved",
            Self::Denied { .. } => "denied",
            Self::Expired { .. } => "expired",
        }
    }
}

/// Operator: read the signed request and any response decision, reporting an
/// approved outcome only after every signature, digest and binding matches.
pub fn evaluate_status(
    discovery: &protected::Discovery,
    exchange: &Exchange,
    agent_name: &str,
    request_id: &str,
    now_secs: u64,
) -> Result<StatusOutcome, KspError> {
    if !agent::valid_name(agent_name) || !valid_request_id(request_id) {
        return Err(KspError::Usage("invalid agent name or request id".into()));
    }
    let request_bytes =
        exchange.read_own_request_file(agent_name, &format!("{request_id}.json"))?;
    let signed_request = parse_request_file(&request_bytes, request_id, agent_name)?;
    let decision_bytes = exchange.read_response_file(agent_name, request_id, "decision.json")?;
    let Some(decision_bytes) = decision_bytes else {
        if now_secs >= signed_request.request.expires_at {
            return Ok(StatusOutcome::Expired { decision: None });
        }
        return Ok(StatusOutcome::Pending);
    };
    let decision =
        verify_decision_for_request(&discovery.binding, &signed_request, &decision_bytes)?;
    match decision.decision.outcome {
        DecisionOutcome::Denied => Ok(StatusOutcome::Denied {
            decision: Box::new(decision),
        }),
        DecisionOutcome::Expired => Ok(StatusOutcome::Expired {
            decision: Some(Box::new(decision)),
        }),
        DecisionOutcome::Approved => {
            let token_bytes = exchange
                .read_response_file(agent_name, request_id, "token.ksp")?
                .ok_or_else(|| {
                    KspError::Usage("the approved decision has no token file; refuse it".into())
                })?;
            // Verify every binding without the lifetime check so status can
            // report an expired approved token as expired instead of a refusal.
            let (token, reference) = verify_token_for_request(
                &discovery.binding,
                &signed_request,
                &decision.decision,
                &token_bytes,
                0,
            )?;
            if now_secs >= token.header.expires_at {
                return Ok(StatusOutcome::Expired {
                    decision: Some(Box::new(decision)),
                });
            }
            let token_path = exchange.token_path(agent_name, request_id)?;
            Ok(StatusOutcome::Approved {
                decision: Box::new(decision),
                token_path,
                reference,
            })
        }
    }
}

/// Operator: poll for a request decision.
pub fn status(
    discovery: &protected::Discovery,
    request_id: &str,
    agent_name: &str,
    json: bool,
) -> Result<i32, KspError> {
    require_operator(discovery)?;
    let exchange = Exchange::for_discovery(discovery);
    let outcome = evaluate_status(discovery, &exchange, agent_name, request_id, now())?;
    if json {
        let mut value = json!({
            "ok": true,
            "mode": "protected",
            "request_id": request_id,
            "agent": agent_name,
            "status": outcome.label(),
        });
        match &outcome {
            StatusOutcome::Approved {
                decision,
                token_path,
                reference,
            } => {
                value["decided_at"] = json!(decision.decision.decided_at);
                value["share_ref"] = json!(decision.decision.share_id);
                value["reference"] = json!(reference);
                value["recipient_key_id"] = json!(decision.decision.recipient_key_id);
                value["recipient_fingerprint"] = json!(decision.decision.recipient_fingerprint);
                value["expires_at"] = json!(decision.decision.share_expires_at);
                value["uses"] = json!(decision.decision.uses);
                value["token"] = json!(token_path);
            }
            StatusOutcome::Denied { decision } => {
                value["decided_at"] = json!(decision.decision.decided_at);
            }
            StatusOutcome::Expired { decision } => {
                if let Some(decision) = decision {
                    value["decided_at"] = json!(decision.decision.decided_at);
                }
            }
            StatusOutcome::Pending => {}
        }
        ops::emit(true, value);
    } else {
        match outcome {
            StatusOutcome::Pending => {
                println!("Request {request_id} is pending. No approved token exists yet.");
            }
            StatusOutcome::Approved {
                decision,
                token_path,
                reference,
            } => {
                println!("Request {request_id} is approved.");
                println!("Share reference: {reference}");
                println!("Token: {}", token_path.display());
                println!(
                    "Expires at {}; uses: {}; decided at {}.",
                    decision.decision.share_expires_at,
                    decision.decision.uses,
                    decision.decision.decided_at
                );
            }
            StatusOutcome::Denied { decision } => {
                println!(
                    "Request {request_id} was denied at {}.",
                    decision.decision.decided_at
                );
            }
            StatusOutcome::Expired { .. } => {
                println!("Request {request_id} is expired.");
            }
        }
    }
    Ok(0)
}

/// Operator: verify the approved decision and token, then copy the verified
/// token into the agent's private directory. Repeated calls are idempotent
/// and never mint another share.
pub fn fetch(
    discovery: &protected::Discovery,
    request_id: &str,
    agent_name: &str,
    json: bool,
) -> Result<i32, KspError> {
    require_operator(discovery)?;
    if !agent::valid_name(agent_name) || !valid_request_id(request_id) {
        return Err(KspError::Usage("invalid agent name or request id".into()));
    }
    let exchange = Exchange::for_discovery(discovery);
    let outcome = evaluate_status(discovery, &exchange, agent_name, request_id, now())?;
    let (decision, token_path, reference) = match outcome {
        StatusOutcome::Approved {
            decision,
            token_path,
            reference,
        } => (decision, token_path, reference),
        StatusOutcome::Pending => {
            return Err(KspError::Usage(
                "the request is still pending; no approved token exists yet".into(),
            ));
        }
        StatusOutcome::Denied { .. } => {
            return Err(KspError::Usage(
                "the request was denied; no token exists".into(),
            ));
        }
        StatusOutcome::Expired { .. } => {
            return Err(KspError::Usage(
                "the request expired; no token exists".into(),
            ));
        }
    };
    let home = operator_home(discovery)?;
    let keys = agent_key::load_existing(&home, agent_name)?;
    let request_bytes =
        exchange.read_own_request_file(agent_name, &format!("{request_id}.json"))?;
    let signed_request = parse_request_file(&request_bytes, request_id, agent_name)?;
    if signed_request.request.recipient_public != keys.recipient_public() {
        return Err(KspError::Usage(
            "the request was signed for different agent keys than the Operator home now holds"
                .into(),
        ));
    }
    let token_bytes = exchange
        .read_response_file(agent_name, request_id, "token.ksp")?
        .ok_or_else(|| KspError::Usage("the approved token disappeared".into()))?;
    // Reverify before copying; evaluate_status already verified the binding.
    let _ = verify_token_for_request(
        &discovery.binding,
        &signed_request,
        &decision.decision,
        &token_bytes,
        now(),
    )?;
    let dir = agent_key::fetched_request_dir(&home, agent_name, request_id)?;
    ensure_private_agent_dir(&dir)?;
    let target = dir.join("token.ksp");
    ensure_existing_or_absent_private(&target)?;
    if target.exists() {
        let existing =
            fs::read(&target).map_err(|e| KspError::Io(format!("{}: {e}", target.display())))?;
        if existing != token_bytes {
            return Err(KspError::Usage(
                "a different token is already stored for this request; refusing to replace it"
                    .into(),
            ));
        }
    } else {
        keyspout_store::write_private(&target, &token_bytes)
            .map_err(|e| KspError::Io(e.to_string()))?;
    }
    let decision_bytes =
        serde_json::to_vec_pretty(&*decision).map_err(|e| KspError::Format(e.to_string()))?;
    let decision_target = dir.join("decision.json");
    let existing_decision = if decision_target.exists() {
        fs::read(&decision_target)
            .map_err(|e| KspError::Io(format!("{}: {e}", decision_target.display())))?
    } else {
        Vec::new()
    };
    if existing_decision != decision_bytes {
        keyspout_store::write_private(&decision_target, &decision_bytes)
            .map_err(|e| KspError::Io(e.to_string()))?;
    }
    let _ = token_path;
    if json {
        ops::emit(
            true,
            json!({
                "ok": true,
                "mode": "protected",
                "request_id": request_id,
                "agent": agent_name,
                "reference": reference,
                "token": target,
                "decision": decision_target,
                "share_ref": decision.decision.share_id,
                "expires_at": decision.decision.share_expires_at,
                "uses": decision.decision.uses,
                "next": format!("ksp run --token {} --agent {} -- <command...>", target.display(), agent_name),
            }),
        );
    } else {
        println!("Fetched verified token for '{agent_name}'.");
        println!("Share reference: {reference}");
        println!("Token: {}", target.display());
        println!(
            "Run it with: ksp run --token {} --agent {} -- <command...>",
            target.display(),
            agent_name
        );
    }
    Ok(0)
}

fn ensure_private_agent_dir(path: &Path) -> Result<(), KspError> {
    let uid = protected::current_uid();
    let mut chain = Vec::new();
    let mut cur = Some(path);
    while let Some(p) = cur {
        chain.push(p.to_path_buf());
        if p.file_name().and_then(|n| n.to_str()) == Some(".keyspout-agents") {
            break;
        }
        cur = p.parent();
    }
    if chain
        .last()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        != Some(".keyspout-agents")
    {
        return Err(KspError::Usage(
            "the agent private directory is not under the Operator home".into(),
        ));
    }
    chain.reverse();
    for p in chain {
        match fs::symlink_metadata(&p) {
            Ok(meta) => {
                if meta.file_type().is_symlink()
                    || !meta.is_dir()
                    || meta.uid() != uid
                    || meta.mode() & 0o777 != 0o700
                    || keyspout_store::has_extended_acl(&p)?
                {
                    return Err(KspError::Usage(format!(
                        "{} must be a private 0700 directory owned by this account",
                        p.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if !p.parent().map(|parent| parent.is_dir()).unwrap_or(false) {
                    return Err(KspError::Usage(format!(
                        "the Operator home for {} does not exist",
                        p.display()
                    )));
                }
                fs::create_dir(&p).map_err(|e| KspError::Io(format!("{}: {e}", p.display())))?;
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&p, fs::Permissions::from_mode(0o700))
                    .map_err(|e| KspError::Io(format!("{}: {e}", p.display())))?;
            }
            Err(e) => return Err(KspError::Io(format!("{}: {e}", p.display()))),
        }
    }
    Ok(())
}

fn ensure_existing_or_absent_private(path: &Path) -> Result<(), KspError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(KspError::Usage(format!(
                    "{} is not a regular private file",
                    path.display()
                )));
            }
            if meta.uid() != protected::current_uid() || meta.mode() & 0o777 != 0o600 {
                return Err(KspError::Usage(format!(
                    "{} has unexpected ownership or mode",
                    path.display()
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(KspError::Io(format!("{}: {e}", path.display()))),
    }
}

/// Read the vault password for review/approve from the UI channel when the
/// account-local UI service spawned this process, else from `/dev/tty`,
/// mapping the terminal outcomes to user-facing refusals. Never accepts a
/// password from argv, environment, stdin or a file.
pub fn prompt_password_for_unlock() -> Result<zeroize::Zeroizing<String>, KspError> {
    if let Some(password) = crate::password_channel::take_ui_password() {
        return Ok(password);
    }
    password_input::read_password("Vault password: ").map_err(|e| match e {
        PasswordFailure::Cancelled => {
            KspError::Usage("the password prompt was cancelled; no value was released".into())
        }
        PasswordFailure::Unavailable(m) => KspError::Usage(format!(
            "Protected share review needs a terminal to read the vault password: {m}"
        )),
        PasswordFailure::Io(m) => KspError::Io(format!("could not read the vault password: {m}")),
    })
}

/// Unlock the vault for review/approve and validate its id against the
/// binding. Keeps only the unlocked vault; the password is dropped by the
/// caller as soon as possible.
pub fn unlock_for_share(
    store: &keyspout_store::Store,
    binding: &keyspout_core::protected::ProtectedBinding,
    password: &str,
) -> Result<Vault, KspError> {
    let file = store.read_vault()?;
    let vault = Vault::open(&file, password).map_err(|e| KspError::Usage(e.to_string()))?;
    if vault.id != binding.vault_id {
        return Err(KspError::Usage(
            "the unlocked vault id does not match the protected binding".into(),
        ));
    }
    Ok(vault)
}

/// Operator: load the verified token for a request and run the requested
/// command with the value in its environment. This path never calls `su` or
/// any account switch; it uses the agent-held X25519 key.
pub fn run_local(
    discovery: &protected::Discovery,
    token_arg: &Path,
    agent_name: &str,
    command: &[String],
) -> Result<i32, KspError> {
    require_operator(discovery)?;
    if command.is_empty() {
        return Err(KspError::Usage(
            "nothing to run: put the command after `--`, for example `ksp run --token token.ksp --agent build -- env`"
                .into(),
        ));
    }
    if !agent::valid_name(agent_name) {
        return Err(KspError::Usage("invalid agent name".into()));
    }
    let home = operator_home(discovery)?;
    let keys = agent_key::load_existing(&home, agent_name)?;
    let agent = keys.recipient()?;
    let token_path = if token_arg.is_dir() {
        token_arg.join("token.ksp")
    } else {
        token_arg.to_path_buf()
    };
    let token = read_token_file_checked(
        &token_path,
        discovery.binding.keyspout_uid,
        &discovery.binding.operator_account,
    )?;
    let trusted = protected::trusted_issuer(&discovery.binding)?;
    let header = token::verify_token_header_trusted(&token, &trusted)
        .map_err(|e| KspError::Usage(format!("the token header is not valid: {e}")))?;
    let key_id =
        agent::key_id(keys.recipient_public()).map_err(|e| KspError::Format(e.to_string()))?;
    if header.recipient != keys.recipient_public()
        || header.recipient_key_id.as_deref() != Some(key_id.as_str())
    {
        return Err(KspError::Usage(
            "this agent cannot use the token: it is addressed to another key".into(),
        ));
    }
    if header.vault_id.as_deref() != Some(discovery.binding.vault_id.as_str()) {
        return Err(KspError::Usage(
            "the token is bound to another vault".into(),
        ));
    }
    let Some(share_id) = header.share_id.as_deref() else {
        return Err(KspError::Usage("the token has no share binding".into()));
    };
    if share_id.len() != 32
        || !share_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(KspError::Usage("the token share id is not valid".into()));
    }
    let now_secs = now();
    let (opened_header, value) = token::open_token_trusted(
        &token,
        &agent,
        &trusted,
        Some(&discovery.binding.vault_id),
        Some(share_id),
        Some(&key_id),
        now_secs,
    )
    .map_err(|e| match e {
        keyspout_core::token::TokenError::Expired => {
            KspError::Usage("the token has expired".into())
        }
        keyspout_core::token::TokenError::WrongAgent => KspError::Usage(
            "this agent cannot open the token: it is addressed to another key".into(),
        ),
        keyspout_core::token::TokenError::UsedUp => {
            KspError::Usage("the token has no uses left".into())
        }
        other => KspError::Format(other.to_string()),
    })?;
    if opened_header.name != header.name {
        return Err(KspError::Format(
            "the token header changed while opening".into(),
        ));
    }
    // Cooperative local counter in the agent's private directory. A copied
    // token and private key bypass it; that limit is documented and accepted.
    let agent_dir = agent_key::agent_dir(&home, agent_name)?;
    let counters = agent_dir.join("counters");
    ensure_private_agent_dir(counters.parent().unwrap_or(&agent_dir))?;
    ensure_private_agent_dir(&counters)?;
    let counter = counters.join(format!("{share_id}.uses"));
    let remaining: u32 = match fs::read_to_string(&counter) {
        Ok(t) => t.trim().parse().unwrap_or(0),
        Err(_) => header.uses,
    };
    if remaining == 0 {
        return Err(KspError::Usage("the token has no uses left".into()));
    }
    let next = remaining - 1;
    let value_text = String::from_utf8(value).map_err(|_| {
        KspError::Format("the shared value is not text and cannot be an env var".into())
    })?;
    let mut value_text = zeroize::Zeroizing::new(value_text);
    if next == 0 {
        // A fetched copy in the agent's private directory can be removed; a
        // Keyspout-owned response token cannot. The local counter stops a
        // cooperative agent in either case.
        if token_path.starts_with(&agent_dir) {
            let _ = fs::remove_file(&token_path);
        }
    }
    keyspout_store::write_private(&counter, next.to_string().as_bytes())
        .map_err(|e| KspError::Io(e.to_string()))?;
    let mut cmd = std::process::Command::new(&command[0]);
    cmd.args(&command[1..]);
    for (key, _) in std::env::vars_os() {
        let key_text = key.to_string_lossy();
        if key_text.starts_with("KSP_") || key_text == "BW_SESSION" {
            cmd.env_remove(key);
        }
    }
    cmd.env(&opened_header.name, value_text.as_str());
    let status = cmd
        .status()
        .map_err(|e| KspError::Io(format!("could not run {}: {e}", command[0])))?;
    use zeroize::Zeroize;
    value_text.zeroize();
    Ok(status.code().unwrap_or(1))
}

fn read_token_file_checked(
    path: &Path,
    keyspout_uid: u32,
    operator_account: &str,
) -> Result<Token, KspError> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(KspError::Usage(format!(
            "the token path {} is not a regular file",
            path.display()
        )));
    }
    if meta.mode() & 0o777 != 0o600 {
        return Err(KspError::Usage("the token file must have mode 0600".into()));
    }
    let current = protected::current_uid();
    if meta.uid() != current
        && (meta.uid() != keyspout_uid
            || !keyspout_store::acl_is_exact(path, operator_account, &["read"], true)?)
    {
        return Err(KspError::Usage(
            "the token file has unexpected ownership or no Operator read ACL".into(),
        ));
    }
    if meta.len() > 64 * 1024 {
        return Err(KspError::Usage("the token file is too large".into()));
    }
    let mut options = fs::OpenOptions::new();
    options.read(true).custom_flags(libc::O_NOFOLLOW);
    use std::io::Read;
    let mut file = options
        .open(path)
        .map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
    let mut text = String::new();
    file.read_to_string(&mut text)
        .map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
    serde_json::from_str(&text)
        .map_err(|e| KspError::Format(format!("the token file is not valid: {e}")))
}

/// Helper used by tests: verify a token opens with a recipient private key
/// and return its plaintext. Kept here so the offline-copy limit is provable.
#[cfg(test)]
pub fn open_for_test(
    token_bytes: &[u8],
    agent: &keyspout_core::agent::Agent,
    binding: &keyspout_core::protected::ProtectedBinding,
    now_secs: u64,
) -> Result<Vec<u8>, KspError> {
    let token: Token =
        serde_json::from_slice(token_bytes).map_err(|e| KspError::Format(e.to_string()))?;
    let trusted = protected::trusted_issuer(binding)?;
    let header = token::verify_token_header_trusted(&token, &trusted)
        .map_err(|e| KspError::Usage(e.to_string()))?;
    let key_id = agent::key_id(&header.recipient).map_err(|e| KspError::Format(e.to_string()))?;
    let (_, value) = token::open_token_trusted(
        &token,
        agent,
        &trusted,
        header.vault_id.as_deref(),
        header.share_id.as_deref(),
        Some(&key_id),
        now_secs,
    )
    .map_err(|e| KspError::Usage(e.to_string()))?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyspout_core::protected::{BINDING_VERSION, Mode, ProtectedBinding};
    use keyspout_core::token::{issuer_signing_key, seal_token_protected};

    fn binding(issuer: &[u8; 32], vault_id: &str) -> ProtectedBinding {
        ProtectedBinding {
            version: BINDING_VERSION,
            mode: Mode::Protected,
            keyspout_account: "keyspout".into(),
            keyspout_uid: 502,
            operator_account: "myuser".into(),
            operator_uid: 503,
            vault_id: vault_id.to_string(),
            trusted_binary: "/usr/local/bin/ksp".into(),
            store_root: "/Users/keyspout/.keyspout".into(),
            issuer_pub: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, issuer),
            created_at: 1,
        }
    }

    fn signed_fixture() -> (
        SignedShareRequest,
        ProtectedBinding,
        keyspout_core::agent::Agent,
        [u8; 32],
    ) {
        let vault_key = [5u8; 32];
        let issuer = issuer_signing_key(&vault_key).verifying_key().to_bytes();
        let (agent_file, agent) = agent::create("build", 1).unwrap();
        let signing = agent::RequestSigningKeyFile::create("build", 1).unwrap();
        let request = ShareRequest::new(
            "0123456789abcdef0123456789abcdef".into(),
            "fedcba9876543210fedcba9876543210".into(),
            100,
            1000,
            1,
            "DATABASE_URL",
            "build",
            &agent_file.public,
            &signing.public,
        )
        .unwrap();
        let signed = SignedShareRequest::sign_with_key_file(request, &signing).unwrap();
        (
            signed,
            binding(&issuer, "a".repeat(32).as_str()),
            agent,
            vault_key,
        )
    }

    #[test]
    fn decision_and_token_binding_verify_and_refuse_changes() {
        let (signed, binding, agent, vault_key) = signed_fixture();
        let issuer = issuer_signing_key(&vault_key);
        let share_id = "b".repeat(32);
        let recipient = agent::parse_public(&signed.request.recipient_public).unwrap();
        let token = seal_token_protected(
            "owner",
            "DATABASE_URL",
            b"value",
            &recipient,
            &signed.request.recipient_key_id,
            &share_id,
            &binding.vault_id,
            500,
            1,
            &vault_key,
        )
        .unwrap();
        let token_digest = share::token_digest(&token).unwrap();
        let review_digest = "c".repeat(64);
        let decision = ShareDecision {
            version: 1,
            review_id: "d".repeat(32),
            request_id: signed.request.request_id.clone(),
            request_digest: signed.digest().unwrap(),
            review_digest,
            secret_name: "DATABASE_URL".into(),
            agent_name: "build".into(),
            record_id: "e".repeat(32),
            record_version: 1,
            record_digest: "f".repeat(64),
            share_id: share_id.clone(),
            recipient_key_id: signed.request.recipient_key_id.clone(),
            recipient_fingerprint: signed.request.recipient_fingerprint.clone(),
            outcome: DecisionOutcome::Approved,
            decided_at: 120,
            share_expires_at: 500,
            uses: 1,
            sweep_interval_secs: 3600,
            token_file: Some("token.ksp".into()),
            token_digest: Some(token_digest.clone()),
        };
        let signed_decision = SignedShareDecision::sign(decision.clone(), &issuer).unwrap();
        let decision_bytes = serde_json::to_vec_pretty(&signed_decision).unwrap();
        let verified = verify_decision_for_request(&binding, &signed, &decision_bytes).unwrap();
        assert_eq!(verified.decision, decision);
        let token_bytes = serde_json::to_vec(&token).unwrap();
        let (_, reference) =
            verify_token_for_request(&binding, &signed, &verified.decision, &token_bytes, 200)
                .unwrap();
        assert_eq!(
            reference,
            format!("{share_id}.{}", signed.request.recipient_key_id)
        );
        let opened = open_for_test(&token_bytes, &agent, &binding, 200).unwrap();
        assert_eq!(opened, b"value");

        // Changed token digest, changed recipient, wrong issuer and expiry fail.
        let mut changed_decision = verified.decision.clone();
        changed_decision.token_digest = Some("0".repeat(64));
        assert!(
            verify_token_for_request(&binding, &signed, &changed_decision, &token_bytes, 200)
                .is_err()
        );
        assert!(
            verify_token_for_request(&binding, &signed, &verified.decision, &token_bytes, 500)
                .is_err()
        );
        let mut other_binding = binding.clone();
        other_binding.issuer_pub = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            issuer_signing_key(&[9u8; 32]).verifying_key().to_bytes(),
        );
        assert!(verify_decision_for_request(&other_binding, &signed, &decision_bytes).is_err());
        let mut changed = signed.request.clone();
        changed.uses = 2;
        let changed_signed = SignedShareRequest::sign_with_key_file(
            changed,
            &agent::RequestSigningKeyFile::create("build", 1).unwrap(),
        );
        assert!(changed_signed.is_err());
    }
}
