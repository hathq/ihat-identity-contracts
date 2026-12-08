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
fn verify_rejects_tampering_wrong_keys_and_expired_assertions() {
    let (value, pk) = signed();
    let (_, wrong_pk) = signed();
    let pinned = policy(&value.key, &pk);
    assert_eq!(
        verify_at(&value, &policy(&value.key, &wrong_pk), NOW),
        Err(AssertionError::SignatureInvalid)
    );
    assert_eq!(
        verify_at(&value, &pinned, value.claims.expires_at_epoch_s),
        Err(AssertionError::TimeInvalid)
    );
    let mut changed = value.clone();
    changed.claims.device_id = "device:replaced".into();
    assert_eq!(
        verify_at(&changed, &pinned, NOW),
        Err(AssertionError::SignatureInvalid)
    );
    changed = value.clone();
    changed.key.epoch += 1;
    assert_eq!(
        verify_at(&changed, &pinned, NOW),
        Err(AssertionError::ContextMismatch)
    );
    assert_eq!(
        verify_at(&changed, &policy(&changed.key, &pk), NOW),
        Err(AssertionError::SignatureInvalid)
    );
    changed.claims.audience = "other-service".into();
    assert_eq!(
        verify_at(&changed, &pinned, NOW),
        Err(AssertionError::ContextMismatch)
    );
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
