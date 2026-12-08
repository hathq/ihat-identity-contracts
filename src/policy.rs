#[derive(Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Assurance {
    Baseline,
    #[default]
    PhishingResistant,
    HardwareBound,
}

pub struct AcceptancePolicy<'a> {
    pub issuer: &'a str,
    pub audience: &'a str,
    pub independently_verified: bool,
    pub minimum_assurance: Assurance,
    pub future_skew_seconds: u32,
    pub revocation_epoch: Option<u64>,
    pub service_account_id: Option<&'a str>,
    pub device_id: Option<&'a str>,
    pub operation_digest: Option<&'a str>,
    pub pairwise_subject: Option<&'a str>,
    pub workload_id: Option<&'a str>,
    pub actor_id: Option<&'a str>,
    pub proof_key_thumbprint: Option<&'a str>,
}

impl<'a> AcceptancePolicy<'a> {
    pub fn new(issuer: &'a str, audience: &'a str) -> Self {
        Self {
            issuer,
            audience,
            independently_verified: false,
            minimum_assurance: Assurance::default(),
            future_skew_seconds: 30,
            revocation_epoch: None,
            service_account_id: None,
            device_id: None,
            operation_digest: None,
            pairwise_subject: None,
            workload_id: None,
            actor_id: None,
            proof_key_thumbprint: None,
        }
    }
}
