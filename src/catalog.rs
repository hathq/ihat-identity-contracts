use crate::RecordError;
use std::sync::OnceLock;
use zixcel_schema_validation::OfflineValidator;

macro_rules! contracts {
    ($( $variant:ident => $name:literal ),+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Contract { $( $variant ),+ }
        impl Contract {
            pub const ALL: [Self; 10] = [$(Self::$variant),+];

            pub const fn example(self) -> &'static str {
                match self { $(Self::$variant =>
                    include_str!(concat!("../examples/", $name, "-v1.example.json"))),+ }
            }

            pub(crate) fn validator(self) -> Result<&'static OfflineValidator, RecordError> {
                match self {
                    $(Self::$variant => {
                        static VALIDATOR: OnceLock<Option<OfflineValidator>> = OnceLock::new();
                        VALIDATOR.get_or_init(|| {
                            let schema = serde_json::from_str(
                                include_str!(concat!("../schemas/", $name, "-v1.schema.json"))
                            ).ok()?;
                            OfflineValidator::compile(&schema, []).ok()
                        }).as_ref().ok_or(RecordError::SchemaUnavailable)
                    }),+
                }
            }
        }
    }
}

contracts! {
    SubjectLink => "subject-link",
    ServiceAccount => "service-account",
    AuthenticatorProjection => "authenticator-projection",
    RegisteredDevice => "registered-device",
    UserSession => "user-session",
    IdentityProviderConnection => "identity-provider-connection",
    StepUpEvidence => "step-up-evidence",
    AccountRecovery => "account-recovery",
    OwnerRecoveryProfile => "owner-recovery-profile",
    RevocationEvent => "revocation-event",
}
