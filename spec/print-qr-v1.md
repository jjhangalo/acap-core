# ACAP Print QR Specification v1 (AC1)

Optical transport of the signed print projection (protocol §4.4)
for paper documents that cannot carry the embedded JUMBF envelope.

## 1. Payload string

```
AC1:<Base45(zlib(print_cose))>
```

- Prefix: `AC1:` (`QR_PREFIX`).
- Body: Base45 (RFC 9285) over zlib (RFC 1950) compression of the
  raw `print_cose` COSE_Sign1 bytes.
- Decompression is bounded: output must not exceed
  `MAX_DECOMPRESSED_QR_BYTES = 8192` bytes. Larger payloads are
  rejected before further processing (zip-bomb guard).

Decoding reverses the steps; any Base45/zlib error, or a
decompressed size over the bound, is a hard failure.

## 2. Short code

Human-dictable identifier derived from `envelope_sha256`
(`SHA-256(attestation_cose)`, protocol §1):

- take the first 5 bytes as a big-endian 40-bit integer;
- emit 8 Crockford Base32 symbols (5 bits each, most
  significant first) from alphabet
  `0123456789ABCDEFGHJKMNPQRSTVWXYZ`;
- format as `ACAP-XXXX-XXXX`.

Example (golden vector): `ACAP-2606-S99X`.

The short code is a *lookup hint and paper cross-check only* —
it is not a signature and must never be treated as proof.

## 3. QR encoding and readability pre-flight

Encoding uses QR error-correction **Level H** (highest
redundancy, ~30% damage tolerance).

### 3.1 Stage 1 — minimum module size

Reject any physical size where the linear module width
`size_mm / (modules + 8)` (including the 4-module quiet zone
on both sides) is below `MIN_MODULE_SIZE_MM = 0.28 mm`
(recommended `0.30 mm`).

### 3.2 Stage 2 — 300 DPI round-trip simulation

The final rendered image (including any centre logo) is
resampled to 300 DPI, mildly blurred (3×3 toner-gain filter),
re-binarised (Otsu), and decoded with `rqrr`. The decoded
bytes must equal the original `print_cose` bit-for-bit;
otherwise generation fails and no PDF/PNG artifact is emitted.

### 3.3 Optional centre logo

A centre logo PNG is permitted within caps:

- logo area `<= 0.16` of the QR area
  (`MAX_LOGO_AREA_RATIO`; recommended `0.14`),
- logo PNG `<= 32 768` bytes (`MAX_COMPANY_LOGO_PNG_BYTES`),
- at least 9 modules of clearance to the nearest finder pattern.

Violation of any cap fails generation (`Qr` error), never a
silent downgrade.

## 4. Printed verification (4-branch resolution)

Given a scanned/extracted `AC1:` payload:

1. **Peek, don't trust.** Decode Base45/zlib (bounded, §1),
   parse the COSE header, and resolve `(org_id, kid)`.
2. **Verify the print COSE signature before trusting any field:**
   look up the author key in the trust bundle and verify with
   `alg = EdDSA (-8)` only (protocol §2.2).
3. Only then resolve the envelope through the configured backend:

   | branch | meaning | result |
   |---|---|---|
   | external | no store configured, or org differs from the local org | signature-valid verdict + `EXTERNAL_ORGANIZATION` advisory |
   | internal-resolved | local record found and its `envelope_sha256` matches the print projection | full attestation verified from the record |
   | internal-tampered | local record found but hash/content mismatch | indeterminate/invalid + `STORE_RECORD_TAMPERED` |
   | index-outdated | record exists on disk but `index_timestamp`/sync state says the local index is stale (`LOCAL_INDEX_OUTDATED`), or the record is absent from the index (`RECORD_MISSING_FROM_INDEX`) | indeterminate — never silently trusted |

4. A mandate supplied via `MandateRepository` (rotation) may be
   substituted for the printed mandate reference, then the full
   attestation chain is verified exactly as in digital mode
   (protocol §6.1).

Printed results always carry a `VISUAL_CONFIRMATION_REQUIRED`
advisory: a QR proves the *envelope*, and the human must still
confirm the paper content matches the signed document.

## 5. Stamping `.print.pdf`

`stamp_pdf_for_print` renders the QR (default 24 mm) plus a
caption (org, author, short code, signed-at) onto a copy of the
signed PDF. Collision guard: existing QR-like grids on the
target page are detected; if the stamp would overlap one
(within `QR_COLLISION_MARGIN_MM = 4 mm`), generation fails
rather than occluding other codes.

Stamping and QR export require **no private key** and are never
blocked by trust-bundle staleness (protocol §6.2).
