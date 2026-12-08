use crate::records::timestamp;
use crate::{AcceptancePolicy, Assurance, Contract, RecordError, validate_record};
use serde_json::Value;
use time::{Duration, OffsetDateTime};

/// Insert both keys atomically only if neither key already exists.
/// Return an error if the transaction is unavailable; callers must reject.
pub trait ReplayStore {
    fn consume_once(&self, evidence_id: &str, nonce_digest: &str) -> Result<bool, RecordError>;
}

fn verify_context(
    record: &Value,
    policy: &AcceptancePolicy<'_>,
    now: OffsetDateTime,
) -> Result<(), RecordError> {
    if !policy.independently_verified {
        return Err(RecordError::Invalid("provider_evidence"));
    }
    check_bindings(
        record,
        &[
            ("issuer", Some(policy.issuer)),
            ("audience", Some(policy.audience)),
            ("service_account_id", policy.service_account_id),
            ("device_id", policy.device_id),
        ],
    )?;
    let latest = now
        .checked_add(Duration::seconds(policy.future_skew_seconds.into()))
        .ok_or(RecordError::Invalid("trusted_time"))?;
    if timestamp(record, "authenticated_at")? > latest {
        return Err(RecordError::Invalid("authenticated_at"));
    }
    if timestamp(record, "expires_at")? <= now {
        return Err(RecordError::Invalid("expires_at"));
    }
    if let Some(epoch) = policy.revocation_epoch
        && record["revocation_epoch"].as_u64() != Some(epoch)
    {
        return Err(RecordError::Invalid("revocation_epoch"));
    }
    let level = match record["assurance"].as_str() {
        Some("baseline") => Assurance::Baseline,
        Some("phishing-resistant") => Assurance::PhishingResistant,
        Some("hardware-bound") => Assurance::HardwareBound,
        _ => return Err(RecordError::Invalid("assurance")),
    };
    if level < policy.minimum_assurance {
        return Err(RecordError::Invalid("assurance"));
    }
    Ok(())
}

fn check_bindings(
    record: &Value,
    bindings: &[(&'static str, Option<&str>)],
) -> Result<(), RecordError> {
    for &(field, expected) in bindings {
        if expected.is_some() && record[field].as_str() != expected {
            return Err(RecordError::Invalid(field));
        }
    }
    Ok(())
}

pub fn verify_session(
    record: &Value,
    policy: &AcceptancePolicy<'_>,
    now: OffsetDateTime,
) -> Result<(), RecordError> {
    validate_record(Contract::UserSession, record)?;
    verify_context(record, policy, now)?;
    check_bindings(record, &[("status", Some("active"))])
}

pub fn consume_step_up(
    record: &Value,
    policy: &AcceptancePolicy<'_>,
    now: OffsetDateTime,
    store: &impl ReplayStore,
) -> Result<(), RecordError> {
    validate_record(Contract::StepUpEvidence, record)?;
    verify_context(record, policy, now)?;
    check_bindings(
        record,
        &[
            ("operation_digest", policy.operation_digest),
            ("pairwise_subject", policy.pairwise_subject),
            ("workload_id", policy.workload_id),
            ("actor_id", policy.actor_id),
            ("proof_key_thumbprint", policy.proof_key_thumbprint),
        ],
    )?;
    let id = record["id"].as_str().ok_or(RecordError::Invalid("id"))?;
    let nonce = record["nonce_digest"]
        .as_str()
        .ok_or(RecordError::Invalid("nonce_digest"))?;
    if !store.consume_once(id, nonce)? {
        return Err(RecordError::Invalid("replay"));
    }
    Ok(())
}
