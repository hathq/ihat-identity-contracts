use crate::Contract;
use serde_json::Value;
use sha2::{Digest, Sha256};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use zixcel_schema_validation::Violation;

#[derive(Debug, PartialEq, Eq)]
pub enum RecordError {
    SchemaUnavailable,
    Schema(Vec<Violation>),
    Invalid(&'static str),
}

impl std::fmt::Display for RecordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SchemaUnavailable => f.write_str("iHAT schema unavailable"),
            Self::Schema(errors) => write!(
                f,
                "iHAT schema rejected record ({} violations)",
                errors.len()
            ),
            Self::Invalid(field) => write!(f, "iHAT validation failed: {field}"),
        }
    }
}

impl std::error::Error for RecordError {}

pub(crate) fn timestamp(
    record: &Value,
    field: &'static str,
) -> Result<OffsetDateTime, RecordError> {
    let raw = record[field].as_str().ok_or(RecordError::Invalid(field))?;
    if raw.as_bytes().get(17..19) == Some(b"60") || raw.starts_with("0000") {
        return Err(RecordError::Invalid(field));
    }
    OffsetDateTime::parse(raw, &Rfc3339).map_err(|_| RecordError::Invalid(field))
}

pub fn validate_record(contract: Contract, record: &Value) -> Result<(), RecordError> {
    let violations = contract.validator()?.violations(record);
    if !violations.is_empty() {
        return Err(RecordError::Schema(violations));
    }
    let created = timestamp(record, "created_at")?;
    let updated = timestamp(record, "updated_at")?;
    if updated < created
        || (matches!(
            contract,
            Contract::StepUpEvidence | Contract::RevocationEvent
        ) && updated != created)
    {
        return Err(RecordError::Invalid("updated_at"));
    }
    let start = match contract {
        Contract::UserSession | Contract::StepUpEvidence => Some("authenticated_at"),
        Contract::AccountRecovery => Some("initiated_at"),
        _ => None,
    };
    if let Some(start) = start
        && timestamp(record, "expires_at")? <= timestamp(record, start)?
    {
        return Err(RecordError::Invalid("expires_at"));
    }
    if contract == Contract::OwnerRecoveryProfile {
        verify_recovery_key(record)?;
    }
    if record["digest"].as_str() != crate::record_digest(record).as_deref() {
        return Err(RecordError::Invalid("digest"));
    }
    Ok(())
}

fn verify_recovery_key(record: &Value) -> Result<(), RecordError> {
    let hex = record["public_key_hex"].as_str().unwrap_or_default();
    let key: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|index| {
            hex.get(index..index + 2)
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                .ok_or(RecordError::Invalid("public_key_hex"))
        })
        .collect::<Result<_, _>>()?;
    let fingerprint = hex::encode(Sha256::digest(&key));
    for field in ["key_fingerprint", "authority_id", "key_id"] {
        let actual = record[field].as_str().unwrap_or_default();
        if if field == "key_fingerprint" {
            actual != fingerprint
        } else {
            !actual.ends_with(&fingerprint)
        } {
            return Err(RecordError::Invalid(field));
        }
    }
    Ok(())
}
