use ihat_identity_record_contracts::{
    AcceptancePolicy, Contract, RecordError, ReplayStore, consume_step_up, parse_object,
    record_digest, verify_session,
};
use serde_json::{Value, json};
use std::{collections::HashSet, sync::Mutex};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

#[derive(Default)]
struct Memory(Mutex<HashSet<(bool, String)>>);

impl ReplayStore for Memory {
    fn consume_once(&self, id: &str, nonce: &str) -> Result<bool, RecordError> {
        let mut state = self.0.lock().map_err(|_| RecordError::Invalid("store"))?;
        let keys = [(false, id.to_owned()), (true, nonce.to_owned())];
        if keys.iter().any(|key| state.contains(key)) {
            return Ok(false);
        }
        state.extend(keys);
        Ok(true)
    }
}

fn example(kind: Contract) -> Value {
    parse_object(kind.example().as_bytes(), 262_144).unwrap()
}

fn now() -> OffsetDateTime {
    OffsetDateTime::parse("2026-08-03T01:00:30Z", &Rfc3339).unwrap()
}

fn change(record: &Value, field: &str, value: Value) -> Value {
    let mut record = record.clone();
    record[field] = value;
    record["digest"] = json!(record_digest(&record));
    record
}

#[test]
fn expected_session_only() {
    let record = example(Contract::UserSession);
    let mut policy = AcceptancePolicy::new("https://id.ihat.online", "nerp");
    assert!(verify_session(&record, &policy, now()).is_err());
    policy.independently_verified = true;
    policy.service_account_id = record["service_account_id"].as_str();
    policy.device_id = record["device_id"].as_str();
    policy.revocation_epoch = Some(0);
    assert_eq!(verify_session(&record, &policy, now()), Ok(()));
    for (field, value) in [
        ("issuer", json!("https://issuer.example")),
        ("audience", json!("different")),
        ("status", json!("revoked")),
        ("device_id", json!("device/other")),
        ("service_account_id", json!("service-account/other")),
        ("revocation_epoch", json!(1)),
        ("expires_at", json!("2026-08-03T01:00:30.000Z")),
    ] {
        assert_eq!(
            verify_session(&change(&record, field, value), &policy, now()),
            Err(RecordError::Invalid(field))
        );
    }
    let weak = change(
        &change(&record, "assurance", json!("baseline")),
        "authentication_methods",
        json!(["totp"]),
    );
    assert_eq!(
        verify_session(&weak, &policy, now()),
        Err(RecordError::Invalid("assurance"))
    );
}

#[test]
fn step_up_has_single_atomic_acceptance_even_across_threads() {
    let record = example(Contract::StepUpEvidence);
    let mut policy = AcceptancePolicy::new("https://id.ihat.online", "nerp");
    policy.independently_verified = true;
    policy.operation_digest = record["operation_digest"].as_str();
    policy.service_account_id = record["service_account_id"].as_str();
    policy.pairwise_subject = record["pairwise_subject"].as_str();
    policy.device_id = record["device_id"].as_str();
    policy.workload_id = record["workload_id"].as_str();
    policy.actor_id = record["actor_id"].as_str();
    policy.proof_key_thumbprint = record["proof_key_thumbprint"].as_str();
    let store = Memory::default();
    for (field, value) in [
        (
            "operation_digest",
            json!(format!("sha256:{}", "7".repeat(64))),
        ),
        ("pairwise_subject", json!("pairwise_nerp_subject_002")),
        ("device_id", json!("device/other")),
        ("workload_id", json!("local-workload/other")),
        ("actor_id", json!("service/other")),
    ] {
        assert!(
            consume_step_up(&change(&record, field, value), &policy, now(), &store).is_err(),
            "{field}"
        );
    }
    std::thread::scope(|scope| {
        let runs: Vec<_> = (0..8)
            .map(|_| scope.spawn(|| consume_step_up(&record, &policy, now(), &store)))
            .collect();
        let accepted = runs
            .into_iter()
            .map(|run| run.join().unwrap())
            .filter(Result::is_ok)
            .count();
        assert_eq!(accepted, 1);
    });
    let candidate = change(&record, "id", json!("step-up/another-valid-id"));
    assert_eq!(
        consume_step_up(&candidate, &policy, now(), &store),
        Err(RecordError::Invalid("replay"))
    );
}
