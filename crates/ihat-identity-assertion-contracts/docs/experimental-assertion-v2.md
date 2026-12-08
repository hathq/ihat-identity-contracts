# Experimental device assertion v2

This opt-in prototype adds a separate iHAT device assertion schema with the
ML-DSA-65 signature suite. It is not a v1 extension, JOSE/COSE envelope,
certificate, hybrid signature, or a production issuance profile. The default
build and v1 bytes are unchanged.

## Wire contract

- Schema: `ihat://identity/device-identity-assertion/v2`.
- Suite: `ML-DSA-65` only. No user-selected provider or algorithm negotiation.
- Key binding: issuer, key ID, and nonzero key epoch are part of the signature.
  The relying party pins these and the exact raw 1,952-byte public key, plus its
  expected audience and service.
- Signature: exactly 3,309 bytes in lower-case hexadecimal, optional only while
  constructing a local signing input. The verifier does not accept empty data.
- Signed bytes: fixed `IHAT-DEVICE-IDENTITY-ASSERTION-V2\n` prefix, followed
  by the length-framed ordered fields in `canonical_payload`. The records
  bind the assertion purpose, suite, key, nonce, validity and scope; the
  signature field is never itself signed. ML-DSA operates on that complete
  message, not a digest passed in from another signing protocol.

## Verification boundary

Build the verification policy from trusted relying-party configuration. Do not
derive the expected issuer, audience, service, key ID or epoch from the incoming
assertion or let it choose its verification key. Supply trusted time.

A successful `verify_at` confirms the signature, pinned context, and validity
window. It does not authorize an action, prevent replay, or check current
revocation status. Enforce these separately at the relying party.

Conformance check:

```sh
cargo test --locked --all-targets --features experimental-mldsa-v2
```

The tests generate ephemeral keys in an isolated process. No production signing
API, key generation, key rotation, replay protection, or revocation store is
added by this crate. Consumer deployment requires independent implementation
vectors, issuer/key-purpose provisioning, replay and revocation checks, wire
limits in each consumer, audit, explicit enablement, and release review.

[RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html) describes ML-DSA for
standard JOSE/COSE envelopes; this distinct format does not claim that
interoperability. Algorithm semantics are from
[FIPS 204](https://csrc.nist.gov/pubs/fips/204/final); neither the prototype nor
its use of AWS-LC claims a FIPS-validated deployment.

The optional provider is [aws-lc-rs 1.19.0](https://github.com/aws/aws-lc-rs/releases/tag/v1.19.0).
The crate manifest declares ISC and Apache-2.0-or-ISC terms; the bundled
`aws-lc-sys` dependency carries additional third-party notices. Review the
upstream licenses before distributing a linked binary.
