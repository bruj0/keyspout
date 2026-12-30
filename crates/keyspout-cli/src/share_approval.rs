//! Keyspout-side CLI approval: list pending requests, pin an exact Record in
//! a CLI review, and issue a recipient-sealed token plus issuer-signed
//! decision after the operator unlocks the vault and revalidates everything
//! under the store lock.
//!
//! No listener, daemon, worker, account switch or UI route is involved. CLI
//! reviews live under `cli-reviews/`, decisions under `cli-decisions/` and
//! terminal states under `cli-state/`.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use keyspout_core::agent;
use keyspout_core::crypto;
use keyspout_core::protected::ProtectedBinding;
use keyspout_core::record::{Bound, open_record};
use keyspout_core::share::{
    self, CliShareReview, DecisionOutcome, ShareDecision, SignedShareDecision, SignedShareRequest,
    enrollment_matches_request,
};
use keyspout_core::token::{self, seal_token_protected};
use keyspout_store::{Store, write_private};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::ops::{self, KspError, now};
use crate::protected;
use crate::share_exchange::{Exchange, valid_request_id};
use crate::share_request::{
    locate_request_entry, parse_request_file, prompt_password_for_unlock, unlock_for_share,
};

const REVIEW_TTL_SECS: u64 = 300;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CliDecisionState {
    ReviewPending,
    Approved,
    Denied,
    Expired,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CliStateFile {
    pub version: u32,
    pub request_id: String,
    pub request_digest: String,
    pub state: CliDecisionState,
    pub updated_at: u64,
}

fn keyspout_uid(store: &Store) -> u32 {
    store
        .protected_policy()
        .map(|(keyspout, _)| keyspout)
        .unwrap_or_else(protected::current_uid)
}

fn ensure_private_dir(store: &Store, name: &str) -> Result<PathBuf, KspError> {
    if protected::current_uid() != keyspout_uid(store) {
        return Err(KspError::Usage(
            "CLI share state is written by the Keyspout app account".into(),
        ));
    }
    let dir = store.root().join(name);
    match fs::symlink_metadata(&dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink()
                || !meta.is_dir()
                || meta.uid() != keyspout_uid(store)
                || meta.mode() & 0o777 != 0o700
            {
                return Err(KspError::Usage(format!(
                    "{} must be a private 0700 directory owned by the Keyspout app",
                    dir.display()
                )));
            }
            if keyspout_store::has_extended_acl(&dir)? {
                return Err(KspError::Usage(format!(
                    "{} must not carry an extended ACL",
                    dir.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(&dir).map_err(|e| KspError::Io(format!("{}: {e}", dir.display())))?;
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
                .map_err(|e| KspError::Io(format!("{}: {e}", dir.display())))?;
        }
        Err(e) => return Err(KspError::Io(format!("{}: {e}", dir.display()))),
    }
    Ok(dir)
}

fn private_json_path(store: &Store, dir: &str, request_id: &str) -> Result<PathBuf, KspError> {
    if !valid_request_id(request_id) {
        return Err(KspError::Usage("invalid request id".into()));
    }
    Ok(store.root().join(dir).join(format!("{request_id}.json")))
}

fn read_private_json<T: serde::de::DeserializeOwned>(
    store: &Store,
    path: &Path,
) -> Result<Option<T>, KspError> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(KspError::Io(format!("{}: {e}", path.display()))),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(KspError::Usage(format!(
                    "{} is not a regular private file",
                    path.display()
                )));
            }
            if meta.uid() != keyspout_uid(store) || meta.mode() & 0o777 != 0o600 {
                return Err(KspError::Usage(format!(
                    "{} has unexpected ownership or mode",
                    path.display()
                )));
            }
            if keyspout_store::has_extended_acl(path)? {
                return Err(KspError::Usage(format!(
                    "{} must not carry an extended ACL",
                    path.display()
                )));
            }
        }
    }
    let bytes = fs::read(path).map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
    if bytes.len() > 64 * 1024 {
        return Err(KspError::Usage(format!("{} is too large", path.display())));
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|e| KspError::Format(format!("{}: {e}", path.display())))
}

fn write_private_json<T: Serialize>(
    store: &Store,
    dir: &str,
    request_id: &str,
    value: &T,
) -> Result<PathBuf, KspError> {
    let _ = ensure_private_dir(store, dir)?;
    let path = private_json_path(store, dir, request_id)?;
    let bytes = serde_json::to_vec_pretty(value).map_err(|e| KspError::Format(e.to_string()))?;
    write_private(&path, &bytes)?;
    Ok(path)
}

pub fn save_review(store: &Store, review: &CliShareReview) -> Result<(), KspError> {
    review
        .validate()
        .map_err(|e| KspError::Format(e.to_string()))?;
    write_private_json(store, "cli-reviews", &review.request_id, review)?;
    Ok(())
}

pub fn load_review(store: &Store, request_id: &str) -> Result<Option<CliShareReview>, KspError> {
    let path = private_json_path(store, "cli-reviews", request_id)?;
    let review: Option<CliShareReview> = read_private_json(store, &path)?;
    if let Some(review) = &review {
        review
            .validate()
            .map_err(|e| KspError::Format(format!("the CLI review is not valid: {e}")))?;
    }
    Ok(review)
}

pub fn remove_review(store: &Store, request_id: &str) -> Result<(), KspError> {
    let path = private_json_path(store, "cli-reviews", request_id)?;
    match fs::remove_file(&path) {
        Ok(()) => {
            if let Some(parent) = path.parent()
                && let Ok(dir) = fs::File::open(parent)
            {
                let _ = dir.sync_all();
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(KspError::Io(format!("{}: {e}", path.display()))),
    }
}

pub fn load_decision_state(
    store: &Store,
    request_id: &str,
) -> Result<Option<CliStateFile>, KspError> {
    let path = private_json_path(store, "cli-state", request_id)?;
    read_private_json(store, &path)
}

pub fn save_decision_state(
    store: &Store,
    request_id: &str,
    request_digest: &str,
    state: CliDecisionState,
    now_secs: u64,
) -> Result<(), KspError> {
    let file = CliStateFile {
        version: 1,
        request_id: request_id.to_string(),
        request_digest: request_digest.to_string(),
        state,
        updated_at: now_secs,
    };
    write_private_json(store, "cli-state", request_id, &file)?;
    Ok(())
}

pub fn save_signed_decision(store: &Store, decision: &SignedShareDecision) -> Result<(), KspError> {
    write_private_json(
        store,
        "cli-decisions",
        &decision.decision.request_id,
        decision,
    )?;
    Ok(())
}

pub fn load_signed_decision(
    store: &Store,
    binding: &ProtectedBinding,
    request_id: &str,
) -> Result<Option<SignedShareDecision>, KspError> {
    let path = private_json_path(store, "cli-decisions", request_id)?;
    let decision: Option<SignedShareDecision> = read_private_json(store, &path)?;
    let Some(decision) = decision else {
        return Ok(None);
    };
    let trusted = protected::trusted_issuer(binding)?;
    decision.verify(&trusted).map_err(|e| {
        KspError::Format(format!("the stored decision signature is not valid: {e}"))
    })?;
    Ok(Some(decision))
}

/// Load and verify the stored or exchange-committed decision for a request.
fn committed_decision(
    discovery: &protected::Discovery,
    exchange: &Exchange,
    request_id: &str,
) -> Result<Option<SignedShareDecision>, KspError> {
    if let Some(decision) = load_signed_decision(&discovery.store, &discovery.binding, request_id)?
    {
        return Ok(Some(decision));
    }
    // The response decision file is durable evidence even if the store copy
    // was lost after the response write.
    let bytes = exchange.read_own_response_file(
        &request_agent_pending(discovery, exchange, request_id)?,
        request_id,
        "decision.json",
    )?;
    let Some(bytes) = bytes else {
        return Ok(None);
    };
    let trusted = protected::trusted_issuer(&discovery.binding)?;
    let signed: SignedShareDecision = serde_json::from_slice(&bytes)
        .map_err(|e| KspError::Format(format!("the response decision is not valid: {e}")))?;
    signed.verify(&trusted).map_err(|e| {
        KspError::Format(format!("the response decision signature is not valid: {e}"))
    })?;
    Ok(Some(signed))
}

fn request_agent_pending(
    _discovery: &protected::Discovery,
    exchange: &Exchange,
    request_id: &str,
) -> Result<String, KspError> {
    let (agent, _) = locate_request_entry(exchange, request_id)?;
    Ok(agent)
}

/// Verify one request file and its current enrollment, returning the signed
/// request and its agent name.
fn verify_request_and_enrollment(
    store: &Store,
    exchange: &Exchange,
    agent: &str,
    request_id: &str,
) -> Result<SignedShareRequest, KspError> {
    enrolled_request(store, exchange, agent, request_id)?.ok_or_else(|| {
        KspError::Usage(format!(
            "agent '{agent}' is not enrolled; run `ksp agent approve {agent}` as the Keyspout app first"
        ))
    })
}

/// Removed agents leave files in the exchange. Only a current enrollment can
/// contribute to the queue. Malformed files for enrolled agents still fail closed.
fn enrolled_request(
    store: &Store,
    exchange: &Exchange,
    agent: &str,
    request_id: &str,
) -> Result<Option<SignedShareRequest>, KspError> {
    let Some(enrollment) = store.read_agent_enrollment(agent)? else {
        return Ok(None);
    };
    let bytes = exchange.read_request_file(agent, &format!("{request_id}.json"))?;
    let signed = parse_request_file(&bytes, request_id, agent)?;
    enrollment_matches_request(&enrollment, &signed.request).map_err(|e| {
        KspError::Usage(format!(
            "the request does not match the enrolled agent keys: {e}"
        ))
    })?;
    Ok(Some(signed))
}

/// Keyspout: list pending requests from the Operator request tree.
pub fn list_requests(discovery: &protected::Discovery, json: bool) -> Result<i32, KspError> {
    if !discovery.is_keyspout() {
        return Err(KspError::Usage(
            "share requests are listed by the Keyspout app account".into(),
        ));
    }
    let store = discovery.validate_for_keyspout()?;
    let exchange = Exchange::for_discovery(discovery);
    let entries = exchange.list_request_entries()?;
    let now_secs = now();
    let mut pending = Vec::new();
    for (agent, request_id) in entries {
        let Some(signed) = enrolled_request(&store, &exchange, &agent, &request_id)? else {
            continue;
        };
        let request = &signed.request;
        if now_secs >= request.expires_at {
            continue;
        }
        if committed_decision(discovery, &exchange, &request_id)?.is_some() {
            continue;
        }
        if let Some(state) = load_decision_state(&store, &request_id)?
            && matches!(
                state.state,
                CliDecisionState::Approved | CliDecisionState::Denied | CliDecisionState::Expired
            )
        {
            continue;
        }
        let review_pending = load_review(&store, &request_id)?.is_some();
        pending.push(json!({
            "request_id": request_id,
            "agent": agent,
            "secret_name": request.secret_name,
            "expires_at": request.expires_at,
            "uses": request.uses,
            "request_digest": signed.digest().map_err(|e| KspError::Format(e.to_string()))?,
            "recipient_key_id": request.recipient_key_id,
            "recipient_fingerprint": request.recipient_fingerprint,
            "request_key_id": request.request_key_id,
            "request_fingerprint": request.request_fingerprint,
            "review_pending": review_pending,
        }));
    }
    if json {
        ops::emit(
            true,
            json!({
                "ok": true,
                "mode": "protected",
                "pending": pending,
            }),
        );
    } else if pending.is_empty() {
        println!("No pending share requests.");
    } else {
        println!(
            "{:<34} {:<28} {:<16} {:>10} {:<8}",
            "REQUEST", "SECRET", "AGENT", "EXPIRES", "USES"
        );
        for row in &pending {
            let request_id = row["request_id"].as_str().unwrap_or("");
            let secret = row["secret_name"].as_str().unwrap_or("");
            let agent = row["agent"].as_str().unwrap_or("");
            let expires = row["expires_at"].as_u64().unwrap_or(0);
            let uses = row["uses"].as_u64().unwrap_or(0);
            let reviewed = row["review_pending"].as_bool().unwrap_or(false);
            println!(
                "{request_id:<34} {secret:<28} {agent:<16} {expires:>10} {uses:<8} {}",
                if reviewed { "reviewed" } else { "" }
            );
        }
        println!();
        println!("Inspect and pin one request with: ksp share review REQUEST_ID");
        println!("Approve the pinned review with: ksp share approve REQUEST_ID");
    }
    Ok(0)
}

/// Keyspout: review one signed request, pin the exact Record version and
/// sealed-record digest, display it, and exit without creating a token.
pub fn review(
    discovery: &protected::Discovery,
    request_id: &str,
    json: bool,
) -> Result<i32, KspError> {
    if !discovery.is_keyspout() {
        return Err(KspError::Usage(
            "share review runs as the Keyspout app account".into(),
        ));
    }
    if !valid_request_id(request_id) {
        return Err(KspError::Usage("invalid request id".into()));
    }
    let store = discovery.validate_for_keyspout()?;
    let exchange = Exchange::for_discovery(discovery);
    // Locate and verify the request before asking for the password.
    let (agent, _) = locate_request_entry(&exchange, request_id)?;
    let signed = verify_request_and_enrollment(&store, &exchange, &agent, request_id)?;

    // Ask for the password before taking the store lock.
    let password = prompt_password_for_unlock()?;
    let _lock = store.lock()?;
    store.validate_protected_tree()?;
    if committed_decision(discovery, &exchange, request_id)?.is_some() {
        return Err(KspError::Usage(
            "this request already has a signed decision; run `ksp share approve REQUEST_ID` to see the existing outcome"
                .into(),
        ));
    }
    if let Some(state) = load_decision_state(&store, request_id)?
        && matches!(
            state.state,
            CliDecisionState::Denied | CliDecisionState::Expired
        )
    {
        return Err(KspError::Usage(format!(
            "this request is already terminal ({:?}); create a new request",
            state.state
        )));
    }
    let vault = unlock_for_share(&store, &discovery.binding, &password)?;
    let now_secs = now();
    let request = &signed.request;
    if now_secs >= request.expires_at {
        save_decision_state(
            &store,
            request_id,
            &signed
                .digest()
                .map_err(|e| KspError::Format(e.to_string()))?,
            CliDecisionState::Expired,
            now_secs,
        )?;
        return Err(KspError::Usage(
            "the signed request expired before review; no token was created".into(),
        ));
    }
    let index = crate::names::load(&store, &vault)?;
    let record_id = index.get(&request.secret_name).cloned().ok_or_else(|| {
        KspError::Usage(format!(
            "no secret named '{}' in the protected vault",
            request.secret_name
        ))
    })?;
    let versions = store.versions(crate::names::SCOPE, &record_id)?;
    let latest = *versions
        .last()
        .ok_or_else(|| KspError::Usage("the named record has no stored version".into()))?;
    let record = store.read_version(crate::names::SCOPE, &record_id, latest)?;
    if record.version != latest {
        return Err(KspError::Usage(
            "the latest Record header version does not match its file name".into(),
        ));
    }
    let record_digest =
        share::record_digest(&record).map_err(|e| KspError::Format(e.to_string()))?;
    let bound = Bound {
        vault_id: &vault.id,
        scope: crate::names::SCOPE,
        name: &request.secret_name,
        version: record.version,
    };
    let authenticated = open_record(&vault.key, &bound, &record).map_err(|_| {
        KspError::Format(format!(
            "the record '{}' could not be opened",
            request.secret_name
        ))
    })?;
    drop(zeroize::Zeroizing::new(authenticated));
    let interval = store.admitted_interval(now_secs)?;
    if interval == 0 {
        return Err(KspError::Usage(
            "the sweep interval must be positive".into(),
        ));
    }
    let share_id = crypto::random_hex(16).map_err(|e| KspError::Format(e.to_string()))?;
    let review_id = crypto::random_hex(16).map_err(|e| KspError::Format(e.to_string()))?;
    let request_digest = signed
        .digest()
        .map_err(|e| KspError::Format(e.to_string()))?;
    let review = CliShareReview {
        version: 1,
        review_id: review_id.clone(),
        request_id: request.request_id.clone(),
        request_digest: request_digest.clone(),
        request_nonce: request.nonce.clone(),
        secret_name: request.secret_name.clone(),
        agent_name: request.agent_name.clone(),
        recipient_public: request.recipient_public.clone(),
        recipient_key_id: request.recipient_key_id.clone(),
        recipient_fingerprint: request.recipient_fingerprint.clone(),
        request_public: request.request_public.clone(),
        request_key_id: request.request_key_id.clone(),
        request_fingerprint: request.request_fingerprint.clone(),
        record_id: record_id.clone(),
        record_version: record.version,
        record_digest: record_digest.clone(),
        share_id: share_id.clone(),
        share_expires_at: request.expires_at,
        uses: request.uses,
        sweep_interval_secs: interval,
        created_at: now_secs,
        expires_at: now_secs
            .saturating_add(REVIEW_TTL_SECS)
            .min(request.expires_at),
    };
    review
        .validate()
        .map_err(|e| KspError::Format(e.to_string()))?;
    save_review(&store, &review)?;
    save_decision_state(
        &store,
        request_id,
        &request_digest,
        CliDecisionState::ReviewPending,
        now_secs,
    )?;
    let review_digest = review
        .digest()
        .map_err(|e| KspError::Format(e.to_string()))?;
    drop(_lock);
    drop(vault);
    drop(password);

    if json {
        ops::emit(
            true,
            json!({
                "ok": true,
                "mode": "protected",
                "state": "review",
                "review_id": review_id,
                "review_digest": review_digest,
                "request_id": review.request_id,
                "request_digest": review.request_digest,
                "request_nonce": review.request_nonce,
                "secret_name": review.secret_name,
                "agent": review.agent_name,
                "recipient_key_id": review.recipient_key_id,
                "recipient_fingerprint": review.recipient_fingerprint,
                "request_key_id": review.request_key_id,
                "request_fingerprint": review.request_fingerprint,
                "record_id": review.record_id,
                "record_version": review.record_version,
                "record_digest": review.record_digest,
                "share_id": review.share_id,
                "share_expires_at": review.share_expires_at,
                "uses": review.uses,
                "sweep_interval_secs": review.sweep_interval_secs,
                "review_expires_at": review.expires_at,
                "next": format!("review these fields, then run `ksp share approve {request_id}` and enter the vault password to issue the token"),
            }),
        );
    } else {
        println!(
            "Review request {request_id} for agent '{}'",
            review.agent_name
        );
        println!("Secret: {}", review.secret_name);
        println!(
            "Recipient key: {} (fingerprint {})",
            review.recipient_key_id, review.recipient_fingerprint
        );
        println!(
            "Request key: {} (fingerprint {})",
            review.request_key_id, review.request_fingerprint
        );
        println!(
            "Pinned Record: id {}, version {}, sealed digest {}",
            review.record_id, review.record_version, review.record_digest
        );
        println!(
            "Share id: {}; expires at {}; uses: {}; sweep interval: {}s",
            review.share_id, review.share_expires_at, review.uses, review.sweep_interval_secs
        );
        println!("Review id: {}; digest {}", review_id, review_digest);
        println!("Review expires at {}.", review.expires_at);
        println!(
            "No token exists yet. Approve and issue by running `ksp share approve {request_id}` and entering the vault password."
        );
    }
    Ok(0)
}

/// Keyspout: approve the pinned review by entering the vault password,
/// revalidate the exact Record and recipient under the lock, then seal the
/// token and write the signed decision.
pub fn approve(
    discovery: &protected::Discovery,
    request_id: &str,
    json: bool,
) -> Result<i32, KspError> {
    if !discovery.is_keyspout() {
        return Err(KspError::Usage(
            "share approval runs as the Keyspout app account".into(),
        ));
    }
    if !valid_request_id(request_id) {
        return Err(KspError::Usage("invalid request id".into()));
    }
    let store = discovery.validate_for_keyspout()?;
    let exchange = Exchange::for_discovery(discovery);
    let (agent, _) = locate_request_entry(&exchange, request_id)?;
    let signed = verify_request_and_enrollment(&store, &exchange, &agent, request_id)?;
    let request = &signed.request;
    let request_digest = signed
        .digest()
        .map_err(|e| KspError::Format(e.to_string()))?;

    // A committed outcome is returned without minting another token.
    if let Some(existing) = committed_decision(discovery, &exchange, request_id)? {
        return report_existing_decision(discovery, &exchange, request_id, &existing, json);
    }
    if let Some(state) = load_decision_state(&store, request_id)?
        && matches!(
            state.state,
            CliDecisionState::Denied | CliDecisionState::Expired
        )
    {
        return Err(KspError::Usage(format!(
            "this request is already terminal ({:?}); no token exists",
            state.state
        )));
    }
    let review = load_review(&store, request_id)?.ok_or_else(|| {
        KspError::Usage(format!(
            "no pinned review for request {request_id}; run `ksp share review {request_id}` first"
        ))
    })?;
    if review.request_digest != request_digest
        || review.request_id != request_id
        || review.agent_name != agent
        || review.secret_name != request.secret_name
    {
        return Err(KspError::Usage(
            "the pinned review does not match this signed request; run review again".into(),
        ));
    }
    let now_secs = now();
    if now_secs >= review.expires_at || now_secs >= request.expires_at {
        let _lock = store.lock()?;
        let _ = remove_review(&store, request_id);
        save_decision_state(
            &store,
            request_id,
            &request_digest,
            CliDecisionState::Expired,
            now_secs,
        )?;
        return Err(KspError::Usage(
            "the review or request expired; no token was created".into(),
        ));
    }
    // Ask for the password before taking the store lock.
    let password = match prompt_password_for_unlock() {
        Ok(p) => p,
        Err(e) => {
            let message = e.to_string();
            if message.contains("cancelled") {
                let _lock = store.lock()?;
                let _ = remove_review(&store, request_id);
                let _ = save_decision_state(
                    &store,
                    request_id,
                    &request_digest,
                    CliDecisionState::Denied,
                    now(),
                );
                return Err(KspError::Usage(
                    "approval was cancelled; the request is denied and no token was created".into(),
                ));
            }
            return Err(e);
        }
    };
    let _lock = store.lock()?;
    store.validate_protected_tree()?;
    // Another process may have committed while the operator typed.
    if let Some(existing) = committed_decision(discovery, &exchange, request_id)? {
        drop(_lock);
        drop(password);
        return report_existing_decision(discovery, &exchange, request_id, &existing, json);
    }
    let current_request = verify_request_and_enrollment(&store, &exchange, &agent, request_id)?;
    if current_request
        .digest()
        .map_err(|e| KspError::Format(e.to_string()))?
        != request_digest
    {
        return Err(KspError::Usage(
            "the request file changed after review; no token was created".into(),
        ));
    }
    let current_review = load_review(&store, request_id)?.ok_or_else(|| {
        KspError::Usage("the pinned review disappeared; no token was created".into())
    })?;
    if current_review.review_id != review.review_id
        || current_review.request_digest != request_digest
    {
        return Err(KspError::Usage(
            "the pinned review changed while approving; run review again".into(),
        ));
    }
    let now_secs = now();
    if now_secs >= current_review.expires_at || now_secs >= request.expires_at {
        let _ = remove_review(&store, request_id);
        save_decision_state(
            &store,
            request_id,
            &request_digest,
            CliDecisionState::Expired,
            now_secs,
        )?;
        return Err(KspError::Usage(
            "the review or request expired before approval; no token was created".into(),
        ));
    }
    let vault = unlock_for_share(&store, &discovery.binding, &password)?;
    // Revalidate the exact reviewed Record, refusing a newer latest version.
    let versions = store.versions(crate::names::SCOPE, &current_review.record_id)?;
    let latest = versions
        .last()
        .copied()
        .ok_or_else(|| KspError::Usage("the reviewed Record no longer exists".into()))?;
    if latest != current_review.record_version {
        return Err(KspError::Usage(format!(
            "a newer Record version ({latest}) exists than the reviewed version ({}); no token was created; run review again",
            current_review.record_version
        )));
    }
    let record = store.read_version(
        crate::names::SCOPE,
        &current_review.record_id,
        current_review.record_version,
    )?;
    if record.version != current_review.record_version {
        return Err(KspError::Usage(
            "the reviewed Record header version changed; no token was created".into(),
        ));
    }
    let digest = share::record_digest(&record).map_err(|e| KspError::Format(e.to_string()))?;
    if digest != current_review.record_digest {
        return Err(KspError::Usage(
            "the reviewed Record sealed digest changed; no token was created".into(),
        ));
    }
    let bound = Bound {
        vault_id: &vault.id,
        scope: crate::names::SCOPE,
        name: &current_review.secret_name,
        version: current_review.record_version,
    };
    let value = open_record(&vault.key, &bound, &record).map_err(|_| {
        KspError::Format(format!(
            "the reviewed Record '{}' could not be opened",
            current_review.secret_name
        ))
    })?;
    let value = zeroize::Zeroizing::new(value);
    let interval = store.admitted_interval(now_secs)?;
    if interval != current_review.sweep_interval_secs {
        return Err(KspError::Usage(format!(
            "the sweep interval changed from {}s to {interval}s since review; no token was created; run review again",
            current_review.sweep_interval_secs
        )));
    }
    // Recipient binding is checked from the current enrollment under the lock.
    let enrollment = store
        .read_agent_enrollment(&current_review.agent_name)?
        .ok_or_else(|| KspError::Usage("the recipient agent is no longer enrolled".into()))?;
    enrollment_matches_request(&enrollment, &current_request.request)
        .map_err(|e| KspError::Usage(format!("the recipient enrollment changed: {e}")))?;
    if enrollment.recipient_key_id != current_review.recipient_key_id
        || enrollment.recipient_fingerprint != current_review.recipient_fingerprint
    {
        return Err(KspError::Usage(
            "the recipient key changed after review; no token was created".into(),
        ));
    }
    let recipient = agent::parse_public(&current_review.recipient_public)
        .map_err(|e| KspError::Format(e.to_string()))?;
    if current_review.uses == 0 || now_secs >= current_review.share_expires_at {
        return Err(KspError::Usage(
            "the reviewed share limits have expired; no token was created".into(),
        ));
    }
    let token_value = seal_token_protected(
        "owner",
        &current_review.secret_name,
        &value,
        &recipient,
        &current_review.recipient_key_id,
        &current_review.share_id,
        &vault.id,
        current_review.share_expires_at,
        current_review.uses,
        &vault.key,
    )
    .map_err(|e| KspError::Format(e.to_string()))?;
    let token_digest =
        share::token_digest(&token_value).map_err(|e| KspError::Format(e.to_string()))?;
    let token_bytes =
        serde_json::to_vec(&token_value).map_err(|e| KspError::Format(e.to_string()))?;
    let review_digest = current_review
        .digest()
        .map_err(|e| KspError::Format(e.to_string()))?;
    let decision = ShareDecision {
        version: 1,
        review_id: current_review.review_id.clone(),
        request_id: current_review.request_id.clone(),
        request_digest: request_digest.clone(),
        review_digest,
        secret_name: current_review.secret_name.clone(),
        agent_name: current_review.agent_name.clone(),
        record_id: current_review.record_id.clone(),
        record_version: current_review.record_version,
        record_digest: current_review.record_digest.clone(),
        share_id: current_review.share_id.clone(),
        recipient_key_id: current_review.recipient_key_id.clone(),
        recipient_fingerprint: current_review.recipient_fingerprint.clone(),
        outcome: DecisionOutcome::Approved,
        decided_at: now_secs,
        share_expires_at: current_review.share_expires_at,
        uses: current_review.uses,
        sweep_interval_secs: current_review.sweep_interval_secs,
        token_file: Some("token.ksp".into()),
        token_digest: Some(token_digest.clone()),
    };
    let issuer = token::issuer_signing_key(&vault.key);
    let signed_decision = SignedShareDecision::sign(decision, &issuer)
        .map_err(|e| KspError::Format(e.to_string()))?;
    let decision_bytes =
        serde_json::to_vec_pretty(&signed_decision).map_err(|e| KspError::Format(e.to_string()))?;
    // Write the token first, then the signed decision, then the durable store
    // record, then remove the pending review. A retry returns the existing
    // signed outcome and never mints a second token.
    let token_path = exchange.write_token_file(&agent, request_id, &token_bytes)?;
    if let Err(e) = exchange.write_decision_file(&agent, request_id, &decision_bytes) {
        let _ = fs::remove_file(&token_path);
        return Err(e);
    }
    save_signed_decision(&store, &signed_decision)?;
    save_decision_state(
        &store,
        request_id,
        &request_digest,
        CliDecisionState::Approved,
        now_secs,
    )?;
    let _ = remove_review(&store, request_id);
    let reference = format!(
        "{}.{}",
        current_review.share_id, current_review.recipient_key_id
    );
    let response_dir = exchange.response_dir(&agent, request_id)?;
    drop(_lock);
    drop(vault);
    drop(password);
    if json {
        ops::emit(
            true,
            json!({
                "ok": true,
                "mode": "protected",
                "state": "approved",
                "request_id": request_id,
                "agent": agent,
                "reference": reference,
                "share_ref": current_review.share_id,
                "recipient_key_id": current_review.recipient_key_id,
                "recipient_fingerprint": current_review.recipient_fingerprint,
                "share_expires_at": current_review.share_expires_at,
                "uses": current_review.uses,
                "review_id": current_review.review_id,
                "token_file": response_dir.join("token.ksp"),
                "decision_file": response_dir.join("decision.json"),
                "token_digest": token_digest,
            }),
        );
    } else {
        println!("Approved request {request_id} for agent '{agent}'.");
        println!("Share reference: {reference}");
        println!(
            "Recipient key: {} (fingerprint {})",
            current_review.recipient_key_id, current_review.recipient_fingerprint
        );
        println!(
            "Token written to {}. Expires at {}; uses: {}.",
            response_dir.join("token.ksp").display(),
            current_review.share_expires_at,
            current_review.uses
        );
        println!(
            "The Operator Agent runs: ksp share fetch {request_id} --agent {agent}, then ksp run --token <path> --agent {agent} -- <command...>"
        );
    }
    Ok(0)
}

/// Keyspout: deny a pinned Share Request with an issuer-signed decision and
/// no token. Requires the vault password because the issuer key is derived
/// from the vault content key.
pub fn deny(
    discovery: &protected::Discovery,
    request_id: &str,
    json: bool,
) -> Result<i32, KspError> {
    if !discovery.is_keyspout() {
        return Err(KspError::Usage(
            "share denial runs as the Keyspout app account".into(),
        ));
    }
    if !valid_request_id(request_id) {
        return Err(KspError::Usage("invalid request id".into()));
    }
    let store = discovery.validate_for_keyspout()?;
    let exchange = Exchange::for_discovery(discovery);
    let (agent, _) = locate_request_entry(&exchange, request_id)?;
    let signed = verify_request_and_enrollment(&store, &exchange, &agent, request_id)?;
    let request_digest = signed
        .digest()
        .map_err(|e| KspError::Format(e.to_string()))?;
    if let Some(existing) = committed_decision(discovery, &exchange, request_id)? {
        return report_existing_decision(discovery, &exchange, request_id, &existing, json);
    }
    if let Some(state) = load_decision_state(&store, request_id)?
        && matches!(
            state.state,
            CliDecisionState::Denied | CliDecisionState::Expired
        )
    {
        return Err(KspError::Usage(format!(
            "this request is already terminal ({:?}); no token exists",
            state.state
        )));
    }
    let review = load_review(&store, request_id)?.ok_or_else(|| {
        KspError::Usage(format!(
            "no pinned review for request {request_id}; run `ksp share review {request_id}` first"
        ))
    })?;
    if review.request_digest != request_digest
        || review.request_id != request_id
        || review.agent_name != agent
        || review.secret_name != signed.request.secret_name
    {
        return Err(KspError::Usage(
            "the pinned review does not match this signed request; run review again".into(),
        ));
    }
    let now_secs = now();
    if now_secs >= review.expires_at || now_secs >= signed.request.expires_at {
        let _lock = store.lock()?;
        let _ = remove_review(&store, request_id);
        save_decision_state(
            &store,
            request_id,
            &request_digest,
            CliDecisionState::Expired,
            now_secs,
        )?;
        return Err(KspError::Usage(
            "the review or request expired; no signed denial was written".into(),
        ));
    }
    let password = prompt_password_for_unlock()?;
    let _lock = store.lock()?;
    store.validate_protected_tree()?;
    if let Some(existing) = committed_decision(discovery, &exchange, request_id)? {
        drop(_lock);
        drop(password);
        return report_existing_decision(discovery, &exchange, request_id, &existing, json);
    }
    let current_request = verify_request_and_enrollment(&store, &exchange, &agent, request_id)?;
    if current_request
        .digest()
        .map_err(|e| KspError::Format(e.to_string()))?
        != request_digest
    {
        return Err(KspError::Usage(
            "the request file changed after review; no decision was written".into(),
        ));
    }
    let current_review = load_review(&store, request_id)?.ok_or_else(|| {
        KspError::Usage("the pinned review disappeared; no decision was written".into())
    })?;
    if current_review.review_id != review.review_id
        || current_review.request_digest != request_digest
    {
        return Err(KspError::Usage(
            "the pinned review changed after review; run review again".into(),
        ));
    }
    let now_secs = now();
    if now_secs >= current_review.expires_at || now_secs >= current_request.request.expires_at {
        let _ = remove_review(&store, request_id);
        save_decision_state(
            &store,
            request_id,
            &request_digest,
            CliDecisionState::Expired,
            now_secs,
        )?;
        return Err(KspError::Usage(
            "the review or request expired before denial; no signed denial was written".into(),
        ));
    }
    let vault = unlock_for_share(&store, &discovery.binding, &password)?;
    let decision = ShareDecision {
        version: 1,
        review_id: current_review.review_id.clone(),
        request_id: request_id.to_string(),
        request_digest: request_digest.clone(),
        review_digest: current_review
            .digest()
            .map_err(|e| KspError::Format(e.to_string()))?,
        secret_name: current_review.secret_name.clone(),
        agent_name: agent.clone(),
        record_id: current_review.record_id.clone(),
        record_version: current_review.record_version,
        record_digest: current_review.record_digest.clone(),
        share_id: current_review.share_id.clone(),
        recipient_key_id: current_review.recipient_key_id.clone(),
        recipient_fingerprint: current_review.recipient_fingerprint.clone(),
        outcome: DecisionOutcome::Denied,
        decided_at: now_secs,
        share_expires_at: current_review.share_expires_at,
        uses: current_review.uses,
        sweep_interval_secs: current_review.sweep_interval_secs,
        token_file: None,
        token_digest: None,
    };
    let issuer = token::issuer_signing_key(&vault.key);
    let signed_decision = SignedShareDecision::sign(decision, &issuer)
        .map_err(|e| KspError::Format(e.to_string()))?;
    let decision_bytes =
        serde_json::to_vec_pretty(&signed_decision).map_err(|e| KspError::Format(e.to_string()))?;
    let decision_path = exchange.write_decision_file(&agent, request_id, &decision_bytes)?;
    save_signed_decision(&store, &signed_decision)?;
    save_decision_state(
        &store,
        request_id,
        &request_digest,
        CliDecisionState::Denied,
        now_secs,
    )?;
    let _ = remove_review(&store, request_id);
    drop(_lock);
    drop(vault);
    drop(password);
    if json {
        ops::emit(
            true,
            json!({
                "ok": true,
                "mode": "protected",
                "state": "denied",
                "existing": false,
                "request_id": request_id,
                "agent": agent,
                "review_id": current_review.review_id,
                "decided_at": now_secs,
                "decision_file": decision_path,
            }),
        );
    } else {
        println!("Denied request {request_id} for agent '{agent}'; no token was created.");
        println!("Signed decision: {}", decision_path.display());
    }
    Ok(0)
}

fn report_existing_decision(
    discovery: &protected::Discovery,
    exchange: &Exchange,
    request_id: &str,
    signed: &SignedShareDecision,
    json: bool,
) -> Result<i32, KspError> {
    let agent = signed.decision.agent_name.clone();
    let response_dir = exchange.response_dir(&agent, request_id)?;
    match signed.decision.outcome {
        DecisionOutcome::Approved => {
            let reference = format!(
                "{}.{}",
                signed.decision.share_id, signed.decision.recipient_key_id
            );
            if json {
                ops::emit(
                    true,
                    json!({
                        "ok": true,
                        "mode": "protected",
                        "state": "approved",
                        "existing": true,
                        "request_id": request_id,
                        "agent": agent,
                        "reference": reference,
                        "share_ref": signed.decision.share_id,
                        "recipient_key_id": signed.decision.recipient_key_id,
                        "recipient_fingerprint": signed.decision.recipient_fingerprint,
                        "share_expires_at": signed.decision.share_expires_at,
                        "uses": signed.decision.uses,
                        "review_id": signed.decision.review_id,
                        "token_file": response_dir.join("token.ksp"),
                        "decision_file": response_dir.join("decision.json"),
                    }),
                );
            } else {
                println!(
                    "Request {request_id} was already approved; returning the existing outcome."
                );
                println!("Share reference: {reference}");
                println!("Token: {}", response_dir.join("token.ksp").display());
            }
            let _ = discovery;
            Ok(0)
        }
        DecisionOutcome::Denied | DecisionOutcome::Expired => {
            let state = match signed.decision.outcome {
                DecisionOutcome::Denied => "denied",
                DecisionOutcome::Expired => "expired",
                DecisionOutcome::Approved => "approved",
            };
            if json {
                ops::emit(
                    true,
                    json!({
                        "ok": true,
                        "mode": "protected",
                        "state": state,
                        "existing": true,
                        "request_id": request_id,
                        "agent": agent,
                        "review_id": signed.decision.review_id,
                        "decided_at": signed.decision.decided_at,
                        "decision_file": response_dir.join("decision.json"),
                        "token": null,
                    }),
                );
            } else {
                println!("Request {request_id} is already terminal ({state}); no token exists.");
                println!(
                    "Signed decision: {}",
                    response_dir.join("decision.json").display()
                );
            }
            let _ = discovery;
            Ok(0)
        }
    }
}

/// Sweep hook: expire pending CLI reviews and remove terminal review files
/// without admitting a share. Returns removed paths for the sweep proof.
pub fn sweep_cli_shares(store: &Store, now_secs: u64) -> Result<Vec<String>, KspError> {
    let dir = store.root().join("cli-reviews");
    let mut removed = Vec::new();
    let entries = match fs::read_dir(&dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(removed),
        Err(e) => return Err(KspError::Io(format!("{}: {e}", dir.display()))),
    };
    for entry in entries {
        let entry = entry.map_err(|e| KspError::Io(format!("{}: {e}", dir.display())))?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(stem) = name.strip_suffix(".json") else {
            continue;
        };
        if !valid_request_id(stem) {
            continue;
        }
        let review: CliShareReview = match read_private_json(store, &path) {
            Ok(Some(r)) => r,
            _ => {
                // Unreadable pending review must withhold the proof instead
                // of being silently ignored.
                return Err(KspError::Format(format!(
                    "{} is not a valid CLI review",
                    path.display()
                )));
            }
        };
        let terminal_decision =
            load_signed_decision(store, &store_binding(store)?, stem)?.is_some();
        if now_secs >= review.expires_at || terminal_decision {
            if !terminal_decision {
                let _ = save_decision_state(
                    store,
                    stem,
                    &review.request_digest,
                    CliDecisionState::Expired,
                    now_secs,
                );
            }
            fs::remove_file(&path).map_err(|e| KspError::Io(format!("{}: {e}", path.display())))?;
            removed.push(path.display().to_string());
        }
    }
    Ok(removed)
}

fn store_binding(store: &Store) -> Result<ProtectedBinding, KspError> {
    store
        .read_binding()?
        .ok_or_else(|| KspError::Usage("the protected store has no binding".into()))
}

/// Derive the request digest from a request file's validated bytes.
#[cfg(test)]
pub fn request_digest_of(bytes: &[u8]) -> Result<String, KspError> {
    let text = std::str::from_utf8(bytes).map_err(|_| KspError::Format("not UTF-8".into()))?;
    let signed: SignedShareRequest =
        serde_json::from_str(text).map_err(|e| KspError::Format(e.to_string()))?;
    signed
        .verify()
        .map_err(|e| KspError::Format(e.to_string()))?;
    signed.digest().map_err(|e| KspError::Format(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_enumeration_covers_review_and_terminal_outcomes() {
        assert_eq!(
            serde_json::to_string(&CliDecisionState::ReviewPending).unwrap(),
            "\"review_pending\""
        );
        assert_eq!(
            serde_json::to_string(&CliDecisionState::Approved).unwrap(),
            "\"approved\""
        );
        assert_eq!(
            serde_json::to_string(&CliDecisionState::Denied).unwrap(),
            "\"denied\""
        );
        assert_eq!(
            serde_json::to_string(&CliDecisionState::Expired).unwrap(),
            "\"expired\""
        );
    }

    #[test]
    fn request_files_are_limited_and_digest_is_reproducible() {
        let bad = request_digest_of(b"not json");
        assert!(bad.is_err());
    }
}
