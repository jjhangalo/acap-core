# ACAP Protocol Specification v1.0

Offline cryptographic document signing and optical QR verification.
Protocol version string: `1.0` (`PROTOCOL_VERSION`).

This document describes the wire format implemented by `acap-core`.
A conforming verifier must reproduce the checks in §6 exactly;
golden vectors in `test-vectors/v1/` pin the byte-level behaviour.

## 1. Overview

ACAP binds a document to a corporate authority chain offline:

```
Trust root (pinned 32-byte Ed25519 public key, supplied by the caller)
  └─ TrustBundle (.acap-tb)      COSE_Sign1 by trust root
       └─ OrganizationRecord     org root pubkey + pre-registered author keys (kid -> pubkey)
            └─ Mandate (.acap-mnd) COSE_Sign1 by org root
                 └─ Attestation  COSE_Sign1 by author key (per document)
```

The three sibling COSE envelopes (mandate, attestation, print projection)
are packed into a JUMBF superbox (§3) and embedded into a PDF by
incremental update (§5). The print projection is also transported
optically as a QR code (see `print-qr-v1.md`).

`envelope_sha256 = SHA-256(attestation_cose)` is the stable identifier
of a signed generation. It keys the generation store, the QR short
code, and the `GenerationRecord` file name.

## 2. Encoding primitives

### 2.1 Deterministic CBOR

All CBOR emitted by ACAP is deterministic per RFC 8949 §4.2:
preferred (shortest) integer encodings, definite lengths only,
map keys sorted by encoded form, no floating point.
Decoders must reject duplicate map keys where the schema is
map-typed (e.g. the print projection, §4.3).

### 2.2 COSE_Sign1 (EdDSA only)

Every signed object is a `COSE_Sign1` structure with:

- protected header `alg = EdDSA (-8)` — **the only accepted value**;
- payload = deterministic CBOR of the object defined below;
- signature = Ed25519 over the COSE `Sig_structure`.

**Verify before parse.** A verifier must check `alg == -8` and
verify the signature directly over the stored payload bytes
*before* CBOR-deserialising the payload into a typed struct.
Any other `alg` (including algorithm-confusion attempts such as
HMAC or ECDSA identifiers reusing the same bytes) is rejected.

Secret keys are 32-byte Ed25519 seeds held in zeroizing wrappers
(`Zeroize` / `ZeroizeOnDrop`). Public keys are raw 32 bytes;
in JSON they are lowercase hex (64 chars).

## 3. JUMBF container

The envelope embedded in a PDF is an ISO/IEC 19566-5 JUMBF superbox:

```
jumb                              (superbox)
├── jumd                          (description box)
│     ├── UUID (16 bytes)         ACAP_JUMBF_UUID
│     ├── Toggles (1 byte)        0x03 (requestable | label present)
│     └── Label                   "acap.authority_envelope\0"
└── cbor                          (content box)
      └── CBOR array [mandate_cose, attestation_cose, print_cose]
          each element a CBOR byte string (major type 2)
```

Parsers must require this exact child order (`jumd` then `cbor`),
no trailing boxes inside the superbox, and a 3-element array.

## 4. Signed objects

Timestamps are UTC. Free-form claim maps are
`BTreeMap<String, serde_json::Value>` (sorted keys).

### 4.1 TrustBundlePayload (`.acap-tb`, signed by the trust root)

| field | type | notes |
|---|---|---|
| `version` | text | protocol version |
| `sequence` | uint (default 0) | monotonic release number, `>= 1` on newly issued bundles |
| `issued_at` | timestamp | bundle issue time |
| `organizations` | array of OrganizationRecord | see below |
| `revoked_kids` | map kid -> timestamp | non-retroactive revocation (§6.3) |
| `revoked_mandate_ids` | map mandate_id -> timestamp | non-retroactive revocation |

`OrganizationRecord`: `org_id`, `org_name`, `tax_id`,
`org_root_pubkey` (hex), `pre_registered_author_keys`
(map kid -> hex pubkey).

Integrity rules: no duplicate `org_id`; a non-empty `tax_id` or
`org_name` may not map to two different root keys (compared
case-insensitively, trimmed).

### 4.2 MandatePayload (`.acap-mnd`, signed by the org root)

`mandate_id`, `org_id`, `author_id`, `author_public_key_kid`,
`role`, `issued_at`, `expires_at`, `scope`.
Reusable across documents until expiry or revocation.

### 4.3 FileAttestationPayload (signed by the author key)

`version`, `mandate_id`, `document`, `context_claims`,
`predecessor_manifest_hash` (optional 32-byte hex).

`DocumentInfo`: `declared_format`, `hash_algorithm`,
`coverage_index` (array of `{offset/length}` byte regions),
`content_hash` (32-byte hex, SHA-256 over the covered regions).

During signing, `context_claims.environmental_snapshot.signed_at`
and `.capture_device_uuid` are mirrored into the critical fields
(serialised CBOR of `critical_fields` must be `<= 256` bytes,
`MAX_CRITICAL_FIELDS_CBOR_BYTES`).

### 4.4 PrintProjectionPayload (signed by the org root)

Compact integer-keyed CBOR map, keys `1..=10`:

| key | value |
|---|---|
| 1 | `org_id` (text) |
| 2 | `org_name` (text) |
| 3 | `author_id` (text) |
| 4 | `author_role` (text) |
| 5 | `mandate_id` (text) |
| 6 | `author_public_key_kid` (text) |
| 7 | `issued_at` (int, Unix seconds) |
| 8 | `envelope_sha256` (32-byte `bstr`) |
| 9 | `index_timestamp` (int, Unix seconds) |
| 10 | `critical_fields` (CBOR map, `<= 256` bytes) |

See `print-qr-v1.md` for transport and resolution.

### 4.5 GenerationRecord

The persisted record schema: `envelope_sha256` (hex),
`org_id`, `recorded_at`, and the three raw COSE blobs
(`mandate_cose`, `attestation_cose`, `print_cose`) as byte
strings (hex in JSON). It is emitted unconditionally at signing
time when a store is configured, and is the unit of store sync.

## 5. PDF binding

- **Anti-polyglot:** the file must start at offset 0 with
  `%PDF-1.` or `%PDF-2.`; anything else is rejected.
- **Incremental embed:** the JUMBF superbox is appended as a
  PDF incremental update; the original bytes are preserved
  verbatim as the first coverage region `[0, jumbf_offset)`.
- **Exhaustive coverage:** the attestation's `coverage_index`
  must tile the file with zero gaps:
  `[0, jumbf_offset)` + `[jumbf_end, total_len)`.
- **Zero trailing bytes:** nothing may follow the final `%%EOF`.
- The visually rendered pages are untouched; a `.print.pdf`
  may be derived (§ print-qr) without any private key.

Verification recomputes SHA-256 over the covered regions and
compares it to `DocumentInfo.content_hash`, in addition to the
COSE checks in §6.

## 6. Verification semantics

### 6.1 Digital verification

1. Extract the JUMBF superbox; unpack the three COSE blobs.
2. Verify the mandate signature with the org root key from the
   trust bundle (selected by `org_id`), the bundle signature
   with the caller-pinned `trust_root_pubkey`, and the
   attestation signature with the author key resolved by
   `(org_id, kid)` — each verify-before-parse (§2.2).
3. Check mandate window: `issued_at <= signed_at <= expires_at`
   with a `±300 s` clock-drift tolerance
   (`CLOCK_DRIFT_TOLERANCE_SECS`).
4. Check revocation (§6.3) and document binding (§5).
5. Apply trust-floor anti-rollback (§6.4) and,
   optionally, caller-supplied expected-context equality checks.

### 6.2 Asymmetric degradation

Policy blocks **signing only** when:

- the trust bundle is older than 365 days
  (`STALENESS_SIGN_BLOCK_AFTER_DAYS`), or
- local clock drift exceeds `±300 s`.

`verify()`, `inspect()`, `export_print_code()` and
`stamp_pdf_for_print()` are **never** blocked by staleness;
staleness is reported as advisories
(e.g. `TRUST_BUNDLE_EXPIRED_FOR_SIGNING`,
`TRUST_BUNDLE_STALE`) instead of errors.

### 6.3 Revocation (non-retroactive)

`revoked_kids` / `revoked_mandate_ids` map an identifier to its
effective timestamp. A kid/mandate is revoked *at* `t` iff the
document's signed-at time is `>= t`. Documents signed before
`t` remain valid; signatures observed after revocation also
produce post-sign advisories
(`POST_SIGN_REVOCATION_NOTICE`,
`POST_SIGN_KEY_REVOCATION_NOTICE`).

### 6.4 Trust floor (symmetric anti-rollback)

A `TrustFloorStore` persists the highest accepted
`(sequence, issued_at)` pair. In **both** `sign()` and
`verify()`:

- a bundle with `sequence < max_sequence` or
  `issued_at < max_issued_at` is rejected (rollback);
- the floor is advanced **only after** the bundle's COSE
  signature verifies against the pinned trust root — an
  unverified bundle can never poison the floor.

### 6.5 Printed verification

See `print-qr-v1.md` §4. The QR payload is never trusted
before its COSE signature verifies against a key resolved from
the trust bundle; the store lookup happens only after that.

## 7. Generation store layout

`GenerationStore` (filesystem implementation `FsGenerationStore`):

```
<store>/
  records/<2-hex-prefix>/<envelope_sha256-hex>.cbor
  sync_state.json        last sync timestamp / origin
  trust_floor.json       { sequence, issued_at } maximums
```

Record writes are atomic (temp file + rename). LAN sync is
bidirectional record exchange, validating each record's
`envelope_sha256` against its content before accepting it.
The trait `GenerationStoreBackend` (`put_record`, `get_record`,
`last_sync_at`) allows any backing storage; a `MandateRepository`
supplies rotated mandates by `mandate_id`.

## 8. Golden test vectors

`test-vectors/v1/` contains deterministic artifacts generated
from fixed, publicly labelled test keys (see `expected.json`):
`.acap-tb`, `.acap-mnd`, `.signed.pdf`, `.print.pdf`, `qr.png`,
`record.cbor`, and the expected `VerificationResult`.
`crates/acap-core/tests/test_vectors.rs` asserts byte stability;
set `ACAP_WRITE_TEST_VECTORS=1` to regenerate.
