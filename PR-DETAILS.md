# Pull Request Details

This PR adds two standalone Clarity contracts and supporting project files.

What’s included
- consent-record: granular consent storage with scopes, expiry, attestation, and revocation
- access-proof: purpose-bound proof issuance, verification, and revocation
- Documentation updates and minimal project configuration

Why
- Provide a simple, auditable foundation for consent management and access proofs without cross-contract dependencies

How to validate
- Run clarinet check
- Inspect events emitted on create/revoke operations

Notes
- No traits and no cross-contract calls
- Time represented by block-height
