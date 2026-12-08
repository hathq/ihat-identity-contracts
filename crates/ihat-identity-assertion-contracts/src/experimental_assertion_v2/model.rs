use serde::{Deserialize, Serialize};

use crate::canonical::{field_record, number_record};
use crate::{DevicePostureV1, RevocationEpochsV1};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum SignatureSuiteV2 {
    #[serde(rename = "ML-DSA-65")]
    MlDsa65,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AssertionKeyV2 {
    pub id: String,
    pub epoch: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AssertionClaimsV2 {
    pub issuer: String,
    pub audience: String,
    pub service_id: String,
    pub pairwise_subject: String,
    pub device_id: String,
    pub device_proof_key_ref: String,
    pub session_ref: String,
    pub device_posture: DevicePostureV1,
    pub revocation_epochs: RevocationEpochsV1,
    pub issued_at_epoch_s: u64,
    pub expires_at_epoch_s: u64,
    pub nonce: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceIdentityAssertionV2 {
    pub schema: String,
    pub suite: SignatureSuiteV2,
    pub key: AssertionKeyV2,
    pub claims: AssertionClaimsV2,
    pub signature: String,
}

impl DeviceIdentityAssertionV2 {
    /// Length-frames claims and the key binding in a v2-only assertion domain.
    #[must_use]
    pub fn canonical_payload(&self) -> Vec<u8> {
        let mut out = b"IHAT-DEVICE-IDENTITY-ASSERTION-V2\n".to_vec();
        let c = &self.claims;
        let suite = match self.suite {
            SignatureSuiteV2::MlDsa65 => "ML-DSA-65",
        };
        for (name, field) in [
            ("schema", self.schema.as_str()),
            ("purpose", "device-identity-assertion"),
            ("suite", suite),
            ("key.id", self.key.id.as_str()),
            ("issuer", c.issuer.as_str()),
            ("audience", c.audience.as_str()),
            ("service_id", c.service_id.as_str()),
            ("pairwise_subject", c.pairwise_subject.as_str()),
            ("device_id", c.device_id.as_str()),
            ("device_proof_key_ref", c.device_proof_key_ref.as_str()),
            ("session_ref", c.session_ref.as_str()),
            ("device_posture.state", c.device_posture.state.as_str()),
            ("nonce", c.nonce.as_str()),
        ] {
            field_record(&mut out, name, field);
        }
        let epochs = &c.revocation_epochs;
        for (name, field) in [
            ("key.epoch", self.key.epoch),
            ("device_posture.revision", c.device_posture.revision),
            ("revocation.subject", epochs.subject),
            ("revocation.service", epochs.service),
            ("revocation.device", epochs.device),
            ("revocation.session", epochs.session),
            ("issued_at_epoch_s", c.issued_at_epoch_s),
            ("expires_at_epoch_s", c.expires_at_epoch_s),
        ] {
            number_record(&mut out, name, field);
        }
        out
    }
}
