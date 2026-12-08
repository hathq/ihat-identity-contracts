use ihat_identity_record_contracts::{
    Contract, RecordError, parse_object, record_digest, validate_record,
};
use serde_json::json;

#[test]
fn accepts_all_canonical_examples_and_rejects_unknown_fields() {
    for contract in Contract::ALL {
        let mut record = parse_object(contract.example().as_bytes(), 256 * 1024).unwrap();
        assert_eq!(record_digest(&record).as_deref(), record["digest"].as_str());
        assert_eq!(validate_record(contract, &record), Ok(()), "{contract:?}");
        record["not-a-contract-field"] = json!("unknown");
        assert!(matches!(
            validate_record(contract, &record),
            Err(RecordError::Schema(_))
        ));
    }
}

#[test]
fn changed_payload_and_bad_time_are_rejected() {
    let kind = Contract::UserSession;
    let mut record = parse_object(kind.example().as_bytes(), 256 * 1024).unwrap();
    record["revision"] = json!(2);
    assert_eq!(
        validate_record(kind, &record),
        Err(RecordError::Invalid("digest"))
    );
    record["created_at"] = json!("2026-08-03T01:00:60.000Z");
    record["digest"] = json!(record_digest(&record));
    assert!(validate_record(kind, &record).is_err());
}

#[test]
fn immutable_evidence_cannot_change_timestamp_even_with_a_matching_digest() {
    for kind in [Contract::StepUpEvidence, Contract::RevocationEvent] {
        let mut record = parse_object(kind.example().as_bytes(), 256 * 1024).unwrap();
        record["updated_at"] = json!("2026-08-04T01:00:00.000Z");
        record["digest"] = json!(record_digest(&record));
        assert_eq!(
            validate_record(kind, &record),
            Err(RecordError::Invalid("updated_at"))
        );
    }
}

#[test]
fn recovery_key_must_match_its_fingerprint() {
    let kind = Contract::OwnerRecoveryProfile;
    let mut record = parse_object(kind.example().as_bytes(), 256 * 1024).unwrap();
    record["key_fingerprint"] = json!("a".repeat(64));
    record["digest"] = json!(record_digest(&record));
    assert_eq!(
        validate_record(kind, &record),
        Err(RecordError::Invalid("key_fingerprint"))
    );
}
