use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
use ihat_identity_assertion_contracts::{
    AssertionError, DevicePostureV1, RevocationEpochsV1, decode_assertion_strict,
    experimental_assertion_v2::{
        AssertionClaimsV2, AssertionKeyV2, DeviceIdentityAssertionV2, PUBLIC_KEY_BYTES, SCHEMA,
        SIGNATURE_BYTES, SignatureSuiteV2, VerificationPolicy, decode_strict, verify_at,
    },
};

const NOW: u64 = 1_800_000_001;
const ISSUER: &str = "https://identity.example.test";
const AUDIENCE: &str = "crowsi-policy-administrator";
const SERVICE: &str = "service:crowsi";

fn signed() -> (DeviceIdentityAssertionV2, [u8; PUBLIC_KEY_BYTES]) {
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).expect("generate synthetic key");
    let mut value = DeviceIdentityAssertionV2 {
        schema: SCHEMA.into(),
        suite: SignatureSuiteV2::MlDsa65,
        key: AssertionKeyV2 {
            id: "identity-assertion:mldsa65:1".into(),
            epoch: 1,
        },
        claims: AssertionClaimsV2 {
            issuer: ISSUER.into(),
            audience: AUDIENCE.into(),
            service_id: SERVICE.into(),
            pairwise_subject: "pairwise:test".into(),
            device_id: "device:test".into(),
            device_proof_key_ref: "device-proof:test".into(),
            session_ref: "session:test".into(),
            device_posture: DevicePostureV1 {
                state: "compliant".into(),
                revision: 1,
            },
            revocation_epochs: RevocationEpochsV1 {
                subject: 2,
                service: 3,
                device: 4,
                session: 5,
            },
            issued_at_epoch_s: NOW - 1,
            expires_at_epoch_s: NOW + 29,
            nonce: "nonce:test".into(),
        },
        signature: String::new(),
    };
    let mut signature = [0; SIGNATURE_BYTES];
    let written = key
        .sign(&value.canonical_payload(), &mut signature)
        .expect("sign synthetic assertion");
    assert_eq!(written, SIGNATURE_BYTES);
    value.signature = hex::encode(signature);
    (
        value,
        key.public_key()
            .as_ref()
            .try_into()
            .expect("public key length"),
    )
}

fn policy<'a>(
    key: &'a AssertionKeyV2,
    public_key: &'a [u8; PUBLIC_KEY_BYTES],
) -> VerificationPolicy<'a> {
    VerificationPolicy {
        issuer: ISSUER,
        audience: AUDIENCE,
        service_id: SERVICE,
        key,
        public_key,
    }
}

#[test]
fn signed_v2_round_trip_does_not_enable_v1() {
    let (value, pk) = signed();
    let wire = serde_json::to_vec(&value).expect("serialize");
    let decoded = decode_strict(&wire).expect("decode");
    assert_eq!(decoded, value);
    assert_eq!(verify_at(&decoded, &policy(&value.key, &pk), NOW), Ok(()));
    assert!(decode_assertion_strict(&wire).is_err());
}

#[test]
fn verify_rejects_tampering_and_wrong_keys() {
    let (value, pk) = signed();
    let (_, wrong_pk) = signed();
    assert_eq!(
        verify_at(&value, &policy(&value.key, &wrong_pk), NOW),
        Err(AssertionError::SignatureInvalid)
    );
    let mut changed = value.clone();
    changed.claims.device_id = "device:replaced".into();
    assert_eq!(
        verify_at(&changed, &policy(&value.key, &pk), NOW),
        Err(AssertionError::SignatureInvalid)
    );
    let mut changed = value;
    changed.key.epoch += 1;
    assert_eq!(
        verify_at(&changed, &policy(&changed.key, &pk), NOW),
        Err(AssertionError::SignatureInvalid)
    );
}

#[test]
fn each_changed_context_is_rejected_independently() {
    type ContextMutation = fn(&mut DeviceIdentityAssertionV2);
    let (value, pk) = signed();
    let pinned = policy(&value.key, &pk);
    let cases: [(&str, ContextMutation); 5] = [
        ("epoch", |v| v.key.epoch += 1),
        ("key id", |v| {
            v.key.id = "identity-assertion:mldsa65:2".into();
        }),
        ("issuer", |v| {
            v.claims.issuer = "https://other.example.test".into();
        }),
        ("audience", |v| v.claims.audience = "other-audience".into()),
        ("service", |v| v.claims.service_id = "service:other".into()),
    ];
    for (field, mutate) in cases {
        let mut changed = value.clone();
        mutate(&mut changed);
        assert_eq!(
            verify_at(&changed, &pinned, NOW),
            Err(AssertionError::ContextMismatch),
            "{field}"
        );
    }
}

#[test]
fn issued_at_is_inclusive_and_expiry_is_exclusive() {
    let (value, pk) = signed();
    let pinned = policy(&value.key, &pk);
    let issued = value.claims.issued_at_epoch_s;
    let expires = value.claims.expires_at_epoch_s;
    for valid in [issued, expires - 1] {
        assert_eq!(verify_at(&value, &pinned, valid), Ok(()));
    }
    for invalid in [issued - 1, expires] {
        assert_eq!(
            verify_at(&value, &pinned, invalid),
            Err(AssertionError::TimeInvalid)
        );
    }
}

#[test]
fn decoder_enforces_bounds_and_closed_fields() {
    let (value, _) = signed();
    let wire_limit = 16_384;
    let mut at_limit = serde_json::to_vec(&value).expect("serialize");
    at_limit.resize(wire_limit, b' ');
    assert_eq!(decode_strict(&at_limit), Ok(value.clone()));
    at_limit.push(b' ');
    assert_eq!(decode_strict(&at_limit), Err(AssertionError::InputTooLarge));
    assert_eq!(decode_strict(b""), Err(AssertionError::InputTooLarge));

    let wire = serde_json::to_string(&value).expect("serialize");
    let claims = wire.replacen(r#""claims":{"#, r#""claims":{"unknown":true,"#, 1);
    let key = wire.replacen(r#""key":{"#, r#""key":{"epoch":2,"#, 1);
    let top = format!(r#"{{"suite":"ML-DSA-65",{}"#, &wire[1..]);
    let trailing = format!("{wire}{{}}");
    for malformed in [claims, key, top, trailing] {
        assert_ne!(malformed, wire);
        assert_eq!(
            decode_strict(malformed.as_bytes()),
            Err(AssertionError::ContractInvalid)
        );
    }
}

#[test]
fn changed_version_suite_and_malformed_signatures_are_rejected() {
    let (value, _) = signed();
    for (field, invalid) in [
        ("schema", "ihat://identity/device-identity-assertion/v1"),
        ("suite", "Ed25519"),
        ("signature", "zz"),
        ("signature", "aa"),
    ] {
        let mut json = serde_json::to_value(&value).expect("serialize");
        json[field] = invalid.into();
        assert!(decode_strict(&serde_json::to_vec(&json).expect("encode")).is_err());
    }
    let mut invalid = value;
    invalid.signature.replace_range(..1, "A");
    assert!(decode_strict(&serde_json::to_vec(&invalid).expect("encode")).is_err());
}
