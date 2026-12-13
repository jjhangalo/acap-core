# ACAP — offline cryptographic document signing

ACAP (Model 1, open core) signs PDF documents offline with
Ed25519 COSE_Sign1 envelopes embedded as JUMBF, and verifies
them — digitally or from a printed QR code — with no network,
no server, and no vendor infrastructure. Licensed under
Apache-2.0.

```
crates/acap-core    library: sign / verify / inspect / print pipeline
crates/acap-verify  read-only CLI (verify, inspect, short-code)
spec/               protocol-v1.md, print-qr-v1.md
test-vectors/v1/    deterministic golden vectors (byte-stable)
```

Commercial licensing, key vaults, templates and desktop
tooling are deliberately **outside** this repository; they
consume `acap-core` as a one-way dependency.

## Guarantees

- **Offline:** `acap-core` contains no sockets, DNS or HTTP.
- **Pinned trust root:** every sign/verify call takes an
  explicit `trust_root_pubkey: &[u8; 32]`.
- **Verify before parse:** COSE `alg = -8` (EdDSA) only,
  signature checked over stored bytes before CBOR parsing.
- **Deterministic wire format:** RFC 8949 §4.2 CBOR;
  JUMBF carries mandate/attestation/print as canonical `bstr`.
- **Exhaustive PDF binding:** zero-gap coverage of the file,
  zero trailing bytes after `%%EOF`, anti-polyglot header.
- **Asymmetric degradation:** stale bundles (>365 days) or
  clock drift >±300 s block *signing* only; verify, inspect,
  print export and stamping always remain available.
- **Anti-rollback:** the trust floor advances only after
  cryptographic verification, and is enforced on both paths.

## Library usage

```rust
use std::collections::BTreeMap;

use acap_core::clock::FixedClock;
use acap_core::model::PrintChannel;
use acap_core::compliance::{export_print_code, sign, stamp_pdf_for_print, verify_digital, SignRequest, VerifyRequest};

// trust_root_pubkey, mandate_cose and trust_bundle_cose are
// obtained from your deployment's authority (see spec/).
let clock = FixedClock::new(chrono::Utc::now());
let out = sign(&SignRequest {
    document_bytes: &pdf_bytes,
    author_private_key: author_keypair.secret_bytes(),
    mandate_cose: &mandate_cose,
    trust_bundle_cose: &trust_bundle_cose,
    trust_root_pubkey: &trust_root_pubkey,
    context_claims: BTreeMap::new(),
    critical_fields: BTreeMap::new(),
    predecessor_manifest_hash: None,
    format_override: None,
    store: Some(&store),               // optional GenerationStoreBackend
    trust_floor: None,
    clock: &clock,
})?;

let result = verify_digital(&VerifyRequest {
    input_bytes: &out.signed_document,
    trust_bundle_cose: &trust_bundle_cose,
    trust_root_pubkey: &trust_root_pubkey,
    expected_context: BTreeMap::new(),
    local_org_id: None,
    store: None,
    trust_floor: None,
    mandate_repo: None,
    clock: &clock,
})?;
assert!(result.is_valid());

// Paper path: no private key needed.
let qr = export_print_code(&out.signed_document, PrintChannel::Auto)?;
let (print_pdf, _printed_qr) = stamp_pdf_for_print(&out.signed_document)?;
```

Printed-QR verification accepts any `GenerationStoreBackend`
(filesystem via `FsGenerationStore`, or your own store) and an
optional `MandateRepository` for rotated mandates.

## CLI usage (`acap-verify`, read-only)

There is deliberately **no `sign` subcommand** — signing keys
never enter this binary.

```sh
# Verify a signed PDF or a print-qr.png (exit 0 = valid)
acap-verify verify document.signed.pdf \
  --trust-bundle trust.acap-tb \
  --trust-root-key <64-hex-key | key-file> \
  [--store-dir DIR] [--mandates-dir DIR] \
  [--expected-context ctx.json | @ctx.json] \
  [--mode auto|digital|print] [--json]

# UNVERIFIED diagnostic dump of any ACAP artifact
acap-verify inspect document.signed.pdf [--json]

# Human-dictable code for an envelope hash or signed PDF
acap-verify short-code <64-hex-envelope-sha256 | document.signed.pdf>
```

Exit codes: `0` valid/parsed, `1` invalid, indeterminate or
rollback, `2` CLI / IO / malformed key or context errors.

## Development

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --offline
```

Golden vectors are asserted byte-stable by
`crates/acap-core/tests/test_vectors.rs`; regenerate with
`ACAP_WRITE_TEST_VECTORS=1 cargo test --test test_vectors`.
The vector keys are public test material — see `SECURITY.md`.

## Layout of a signed document

- `.signed.pdf` — original PDF + incremental JUMBF update
  (visually untouched).
- `.print.pdf` — signed PDF with QR + caption stamped.
- `qr.png` — AC1 QR of the signed print projection.
- Generation records sync as `records/<2hex>/<sha256>.cbor`
  in a filesystem store; see `spec/protocol-v1.md` §7.
