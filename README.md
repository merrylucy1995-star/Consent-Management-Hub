# Consent-Management-Hub

A minimal, purpose-bound consent and access-proof system built for Stacks using Clarity and Clarinet.

## Overview

This project provides two standalone smart contracts:

- consent-record: Records granular consents with subject pseudonyms, scopes, expiries, and signer attestations, along with revocation support and audit events.
- access-proof: Issues and verifies purpose-bound proof tokens, supports revocation, and emits audit events.

Design constraints:
- No cross-contract calls or trait usage
- Clean, simple implementation focusing on the core features
- Clarity-only contracts (.clar)

## Data model

consent-record
- consents: Map keyed by consent-id (uint) to tuple:
  - subject: (buff 32)
  - scopes: (list 20 (string-ascii 32))
  - expires-at: uint (block height)
  - attestation: (buff 64)
  - revoked: bool
  - created-at: uint
  - revoked-at: (optional uint)
  - revocation-reason: (optional (string-ascii 100))
- Functions:
  - create-consent: create a new consent
  - revoke-consent: revoke a consent with reason
  - append-scope: add a new scope if not present
  - is-active: check liveness by expiry and revocation
  - getters: read-only accessors

access-proof
- proofs: Map keyed by proof-id (uint) to tuple:
  - subject: (buff 32)
  - purpose: (string-ascii 50)
  - consent-id: uint (reference only; no cross-call)
  - valid-until: uint (block height)
  - revoked: bool
  - issued-at: uint
  - revoked-at: (optional uint)
  - revocation-reason: (optional (string-ascii 100))
- Functions:
  - issue-proof: issue a new proof
  - revoke-proof: revoke with reason
  - verify-proof: purpose match + expiry + not revoked
  - getters: read-only accessors

## Development

Requirements:
- Clarinet installed
- Git and GitHub CLI (gh)

Commands:
- clarinet check: Validate contract syntax and type-check
- clarinet console: Local REPL

Recommended workflow:
1. Main branch: initialization and docs only
2. Development branch: all contract work
3. PR from development -> main

## Testing

You can extend the generated Vitest/TypeScript-based tests inside tests/. Example invocations:
- npm run test
- npx clarinet test (if applicable in your setup)

## Security notes
- Pseudonym is stored as a fixed-size 32-byte buffer
- No signature verification on-chain; attestation is stored as bytes for off-chain verification
- Time is represented as block height (uint)

## License
MIT