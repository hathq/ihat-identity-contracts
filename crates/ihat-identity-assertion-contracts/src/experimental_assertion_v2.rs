//! Opt-in experimental ML-DSA-65 assertion. Not enabled by the v1 verifier.

use aws_lc_rs::signature::{ML_DSA_65, UnparsedPublicKey};

use crate::{AssertionError, validation::identifier};

mod model;
pub use model::{AssertionClaimsV2, AssertionKeyV2, DeviceIdentityAssertionV2, SignatureSuiteV2};

pub const SCHEMA: &str = "ihat://identity/device-identity-assertion/v2";
pub const PUBLIC_KEY_BYTES: usize = 1_952;
pub const SIGNATURE_BYTES: usize = 3_309;
const MAXIMUM_WIRE_BYTES: usize = 16_384;

/// Trust parameters selected by the relying party, not by the assertion.
pub struct VerificationPolicy<'a> {
    pub issuer: &'a str,
    pub audience: &'a str,
    pub service_id: &'a str,
    pub key: &'a AssertionKeyV2,
    pub public_key: &'a [u8; PUBLIC_KEY_BYTES],
}

/// Decode and validate one bounded v2 document.
///
/// # Errors
///
/// Rejects invalid fields, size, schema, or unsupported suite.
pub fn decode_strict(wire: &[u8]) -> Result<DeviceIdentityAssertionV2, AssertionError> {
    if wire.is_empty() || wire.len() > MAXIMUM_WIRE_BYTES {
        return Err(AssertionError::InputTooLarge);
    }
    let value = serde_json::from_slice(wire).map_err(|_| AssertionError::ContractInvalid)?;
    validate(&value)?;
    Ok(value)
}

/// Verify the assertion with an explicitly pinned ML-DSA-65 key and context.
///
/// # Errors
///
/// Rejects invalid contracts, context, time, or signatures. There is no v1 fallback.
pub fn verify_at(
    value: &DeviceIdentityAssertionV2,
    policy: &VerificationPolicy<'_>,
    now_epoch_s: u64,
) -> Result<(), AssertionError> {
    validate(value)?;
    let claims = &value.claims;
    if claims.issuer != policy.issuer
        || claims.audience != policy.audience
        || claims.service_id != policy.service_id
        || &value.key != policy.key
    {
        return Err(AssertionError::ContextMismatch);
    }
    if !(claims.issued_at_epoch_s..claims.expires_at_epoch_s).contains(&now_epoch_s) {
        return Err(AssertionError::TimeInvalid);
    }
    let signature = hex::decode(&value.signature).map_err(|_| AssertionError::SignatureInvalid)?;
    UnparsedPublicKey::new(&ML_DSA_65, &policy.public_key[..])
        .verify(&value.canonical_payload(), &signature)
        .map_err(|_| AssertionError::SignatureInvalid)
}

fn validate(value: &DeviceIdentityAssertionV2) -> Result<(), AssertionError> {
    let c = &value.claims;
    let lifetime = c.expires_at_epoch_s.checked_sub(c.issued_at_epoch_s);
    if value.schema != SCHEMA
        || value.key.epoch == 0
        || !identifier(&value.key.id, 128)
        || c.device_posture.state != "compliant"
        || c.device_posture.revision == 0
        || !matches!(lifetime, Some(1..=300))
        || ![
            (&c.issuer, 512),
            (&c.audience, 128),
            (&c.service_id, 128),
            (&c.pairwise_subject, 128),
            (&c.device_id, 128),
            (&c.device_proof_key_ref, 240),
            (&c.session_ref, 128),
            (&c.nonce, 128),
        ]
        .iter()
        .all(|(field, limit)| identifier(field, *limit))
        || value.signature.len() != 2 * SIGNATURE_BYTES
        || !value
            .signature
            .bytes()
            .all(|v| matches!(v, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(AssertionError::ContractInvalid);
    }
    Ok(())
}
