# Security Policy

## Reporting a vulnerability

Report suspected vulnerabilities privately to the maintainers
before public disclosure. Do not open a public issue for a
suspected cryptographic or verification-bypass flaw; include
a minimal reproduction (artifact + expected vs. actual verdict)
so the report can be triaged quickly.

There is currently no dedicated security mailbox; contact the
repository maintainers through their published channels and
mark the message "ACAP security".

## Trust model (summary)

- The caller **pins** the 32-byte trust-root public key
  (`trust_root_pubkey`) on every `sign`/`verify` call. ACAP
  cannot know which root is authoritative for a deployment —
  pinning the wrong key pins the wrong authority. Treat the
  pinned key like a CA root: distribute it out-of-band.
- ACAP is fully offline: the core library opens no sockets,
  performs no DNS, and makes no network calls.
- Signatures are Ed25519 (`alg = EdDSA / -8` only). Any other
  COSE algorithm identifier is rejected before parsing, which
  prevents algorithm-confusion attacks.
- **Verify before parse:** COSE signatures are verified over
  the stored payload bytes prior to CBOR deserialisation.
- Deterministic CBOR (RFC 8949 §4.2) everywhere on the wire;
  duplicate map keys in the print projection are rejected.
- 32-byte Ed25519 secret seeds are wrapped in
  `Zeroize`/`ZeroizeOnDrop` containers.
- Trust-floor anti-rollback advances only *after* a bundle's
  signature verifies, so an unverified bundle cannot poison
  the floor; downgraded bundles are rejected in both signing
  and verification.
- QR payloads are zlib-decompressed under a hard bound
  (8192 bytes) to neutralise decompression bombs, and printed
  payloads are signature-verified before any store lookup.
- PDF binding enforces offset-0 anti-polyglot magic and
  zero-gap coverage with zero trailing bytes after `%%EOF`,
  so bytes cannot be smuggled outside the signed regions.

## Test vector keys are public — never use them

`test-vectors/v1/expected.json` publishes the public keys
derived from fixed test seeds (`[1u8;32]`, `[2u8;32]`,
`[3u8;32]`), labelled TEST VECTOR KEY. The corresponding
private seeds are trivially known. These vectors exist only
for interoperability testing. **Never** sign production
documents with them, and never trust a production bundle
anchored in them.

## Supported versions

This is the v1 protocol line (`PROTOCOL_VERSION = "1.0"`).
Security fixes land on the latest release of the 1.x line;
pre-release snapshots are not supported.
