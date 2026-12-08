//! Validation of iHAT v1 records and contextual evidence.
//! A structurally valid record does not authenticate the caller.
mod acceptance;
mod catalog;
mod digest;
mod policy;
mod records;

pub use acceptance::{ReplayStore, consume_step_up, verify_session};
pub use catalog::Contract;
pub use digest::record_digest;
pub use policy::{AcceptancePolicy, Assurance};
pub use records::{RecordError, validate_record};
pub use zixcel_schema_validation::parse_object;
