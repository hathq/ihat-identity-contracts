# Using ihat-identity-contracts

Exchange account, device and session information through strict identity contracts.

## Before you start

Consumers supply their identity authority, storage and trust integrations.

## First steps

Run from the repository root:

```sh
cargo test --locked --workspace --all-targets
```

A Rust caller selects a known contract before validating it. Treat the payload as
untrusted bytes, and use a byte limit appropriate for the caller:

```rust
use ihat_identity_record_contracts::{Contract, parse_object, validate_record};

let kind = Contract::UserSession;
let record = parse_object(kind.example().as_bytes(), 256 * 1024)?;
validate_record(kind, &record)?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

For a real session or step-up decision, also use the contextual verifier with
independently verified provider evidence, a trusted clock, and, for step-up, an
atomic replay store. See the [verification profile](contract-verification.md).

## How to assess the result

- Validate closed identity and revocation projections.
- Keep secret values out of display and exchange objects.

A passing source-level check establishes only what that check observes. Keep missing configuration, unavailable services and unverified deployment paths visible.

## Continue reading

[Repository overview](../README.md)
