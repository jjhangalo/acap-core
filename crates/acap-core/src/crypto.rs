//! Cryptographic primitives, RFC 8949 §4.2 deterministic CBOR, and Ed25519 `COSE_Sign1` (RFC 9052).
//!
//! Security invariants enforced in this module (v1.0 §6, v1.3 §2.1, v1.5):
//! - Fixed algorithm per protocol version: ONLY `EdDSA` (`-8`) with Ed25519 is accepted.
//! - Verification NEVER re-serializes the payload before checking the signature; the Ed25519
//!   signature is verified directly over the exact stored payload bytes inside `COSE_Sign1`.
//! - Secret key material is wrapped in `zeroize::Zeroizing` so it is wiped from memory on drop.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use ciborium::value::{Integer, Value as CborValue};
use coset::{
    iana, Algorithm, CborSerializable, CoseSign1, CoseSign1Builder, HeaderBuilder,
    TaggedCborSerializable,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::de::DeserializeOwned;
use serde::Serialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{AcapError, Result};
use crate::model::{
    MandatePayload, OrganizationRecord, PrintProjectionPayload, TrustBundlePayload,
    MAX_CRITICAL_FIELDS_CBOR_BYTES,
};

/// Ed25519 keypair with automatic zeroization of the 32-byte secret seed on drop.
pub struct Keypair {
    secret: Zeroizing<[u8; 32]>,
    public: [u8; 32],
}

impl Keypair {
    /// Generates a fresh Ed25519 keypair using OS cryptographic randomness (`OsRng`).
    pub fn generate() -> Self {
        let signing = SigningKey::generate(&mut OsRng);
        let secret = Zeroizing::new(signing.to_bytes());
        let public = signing.verifying_key().to_bytes();
        Self { secret, public }
    }

    /// Reconstructs an Ed25519 keypair from raw 32-byte secret key material.
    pub fn from_secret_bytes(secret_bytes: &[u8]) -> Result<Self> {
        let arr: [u8; 32] = secret_bytes.try_into().map_err(|_| {
            AcapError::Crypto(format!(
                "expected 32-byte Ed25519 secret key, got {} bytes",
                secret_bytes.len()
            ))
        })?;
        let secret = Zeroizing::new(arr);
        let signing = SigningKey::from_bytes(&secret);
        let public = signing.verifying_key().to_bytes();
        Ok(Self { secret, public })
    }

    /// Returns a reference to the 32-byte secret seed.
    pub fn secret_bytes(&self) -> &[u8; 32] {
        &self.secret
    }

    /// Returns the secret seed formatted as lowercase hex wrapped in `Zeroizing`.
    pub fn secret_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(*self.secret))
    }

    /// Returns the 32-byte Ed25519 public verifying key.
    pub fn public_bytes(&self) -> [u8; 32] {
        self.public
    }

    /// Returns the public verifying key formatted as lowercase hex.
    pub fn public_hex(&self) -> String {
        hex::encode(self.public)
    }
}

/// Parses a 32-byte secret key from either raw 32 bytes or a 64-character hex string.
pub fn parse_secret_key_bytes(input: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    if input.len() == 32 {
        let mut arr = Zeroizing::new([0u8; 32]);
        arr.copy_from_slice(input);
        return Ok(arr);
    }
    let text = std::str::from_utf8(input)
        .map_err(|_| AcapError::Crypto("secret key must be 32 raw bytes or 64-char hex".into()))?;
    let trimmed = text.trim();
    let decoded = Zeroizing::new(
        hex::decode(trimmed)
            .map_err(|e| AcapError::Crypto(format!("invalid hex secret key: {e}")))?,
    );
    let arr: [u8; 32] = decoded.as_slice().try_into().map_err(|_| {
        AcapError::Crypto(format!(
            "expected 32-byte secret key, decoded {} bytes",
            decoded.len()
        ))
    })?;
    Ok(Zeroizing::new(arr))
}

/// Parses a 32-byte public key from either raw 32 bytes or a 64-character hex string.
pub fn parse_public_key_bytes(input: &[u8]) -> Result<[u8; 32]> {
    if input.len() == 32 {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(input);
        // Validate it is a valid compressed Edwards point.
        let _ = VerifyingKey::from_bytes(&arr)
            .map_err(|e| AcapError::Crypto(format!("invalid Ed25519 public key: {e}")))?;
        return Ok(arr);
    }
    let text = std::str::from_utf8(input)
        .map_err(|_| AcapError::Crypto("public key must be 32 raw bytes or 64-char hex".into()))?;
    let decoded = hex::decode(text.trim())
        .map_err(|e| AcapError::Crypto(format!("invalid hex public key: {e}")))?;
    let arr: [u8; 32] = decoded.try_into().map_err(|_| {
        AcapError::Crypto("expected 32-byte (64 hex char) Ed25519 public key".into())
    })?;
    let _ = VerifyingKey::from_bytes(&arr)
        .map_err(|e| AcapError::Crypto(format!("invalid Ed25519 public key: {e}")))?;
    Ok(arr)
}

/// Computes SHA-256 over `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

// ============================================================================
// RFC 8949 §4.2 Deterministic CBOR Encoding & Decoding
// ============================================================================

/// Serializes any `Serialize` value to strict RFC 8949 §4.2 deterministic CBOR bytes:
/// - Minimal integer encoding
/// - Definite-length byte strings, text strings, arrays, and maps
/// - Map keys sorted in bytewise lexicographic order of their deterministic CBOR encodings
/// - Duplicate map keys rejected
pub fn to_deterministic_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let mut initial = Vec::new();
    ciborium::ser::into_writer(value, &mut initial)
        .map_err(|e| AcapError::Cbor(format!("CBOR serialization failed: {e}")))?;
    let cbor_val: CborValue = ciborium::de::from_reader(initial.as_slice())
        .map_err(|e| AcapError::Cbor(format!("CBOR intermediate decode failed: {e}")))?;
    encode_deterministic_cbor_value(&cbor_val)
}

/// Encodes a `ciborium::Value` directly according to RFC 8949 §4.2 deterministic CBOR rules.
pub fn encode_deterministic_cbor_value(value: &CborValue) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    write_deterministic_value(value, &mut out)?;
    Ok(out)
}

/// Decodes CBOR bytes into a `DeserializeOwned` type, rejecting trailing unconsumed bytes.
pub fn from_cbor<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    let mut slice = bytes;
    let value: T = ciborium::de::from_reader(&mut slice)
        .map_err(|e| AcapError::Cbor(format!("CBOR decode failed: {e}")))?;
    if !slice.is_empty() {
        return Err(AcapError::Cbor(format!(
            "unexpected {} trailing byte(s) after CBOR value",
            slice.len()
        )));
    }
    Ok(value)
}

/// Decodes CBOR bytes into a `ciborium::Value`, rejecting trailing unconsumed bytes.
pub fn decode_cbor_value(bytes: &[u8]) -> Result<CborValue> {
    from_cbor(bytes)
}

fn write_major_and_arg(major: u8, val: u64, out: &mut Vec<u8>) {
    let mt = major << 5;
    if val <= 23 {
        out.push(mt | (val as u8));
    } else if val <= u8::MAX as u64 {
        out.push(mt | 24);
        out.push(val as u8);
    } else if val <= u16::MAX as u64 {
        out.push(mt | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u32::MAX as u64 {
        out.push(mt | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(mt | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

fn write_deterministic_value(value: &CborValue, out: &mut Vec<u8>) -> Result<()> {
    match value {
        CborValue::Integer(int) => {
            let v: i128 = (*int).into();
            if v >= 0 {
                let u = u64::try_from(v).map_err(|_| {
                    AcapError::Cbor("CBOR positive integer out of u64 range".into())
                })?;
                write_major_and_arg(0, u, out);
            } else {
                // RFC 8949 major type 1 encodes -1 - n
                let n = u64::try_from(-1i128 - v)
                    .map_err(|_| AcapError::Cbor("CBOR negative integer out of range".into()))?;
                write_major_and_arg(1, n, out);
            }
        }
        CborValue::Bytes(b) => {
            write_major_and_arg(2, b.len() as u64, out);
            out.extend_from_slice(b);
        }
        CborValue::Text(s) => {
            write_major_and_arg(3, s.len() as u64, out);
            out.extend_from_slice(s.as_bytes());
        }
        CborValue::Array(items) => {
            write_major_and_arg(4, items.len() as u64, out);
            for item in items {
                write_deterministic_value(item, out)?;
            }
        }
        CborValue::Map(entries) => {
            let mut encoded_pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                let kb = encode_deterministic_cbor_value(k)?;
                let vb = encode_deterministic_cbor_value(v)?;
                encoded_pairs.push((kb, vb));
            }
            // RFC 8949 §4.2.1: bytewise lexicographic sort of encoded map keys
            encoded_pairs.sort_by(|a, b| a.0.cmp(&b.0));
            for pair in encoded_pairs.windows(2) {
                if pair[0].0 == pair[1].0 {
                    return Err(AcapError::Cbor(
                        "duplicate key in CBOR map violates RFC 8949 §4.2".into(),
                    ));
                }
            }
            write_major_and_arg(5, encoded_pairs.len() as u64, out);
            for (kb, vb) in encoded_pairs {
                out.extend_from_slice(&kb);
                out.extend_from_slice(&vb);
            }
        }
        CborValue::Tag(tag, inner) => {
            write_major_and_arg(6, *tag, out);
            write_deterministic_value(inner, out)?;
        }
        CborValue::Bool(false) => out.push(0xf4),
        CborValue::Bool(true) => out.push(0xf5),
        CborValue::Null => out.push(0xf6),
        CborValue::Float(f) => {
            // RFC 8949 §4.2.1 preferred float serialization (shortest exact IEEE 754 width)
            if f.is_nan() {
                // Canonical quiet NaN in half-precision (RFC 8949 §4.2.1)
                out.extend_from_slice(&[0xf9, 0x7e, 0x00]);
            } else {
                let f32_val = *f as f32;
                if (f32_val as f64).to_bits() == f.to_bits() {
                    // Check if exact as IEEE 754 binary16 (via ciborium/half rules for ±0.0, ±inf)
                    if *f == 0.0 {
                        if f.is_sign_negative() {
                            out.extend_from_slice(&[0xf9, 0x80, 0x00]);
                        } else {
                            out.extend_from_slice(&[0xf9, 0x00, 0x00]);
                        }
                    } else if f.is_infinite() {
                        if f.is_sign_negative() {
                            out.extend_from_slice(&[0xf9, 0xfc, 0x00]);
                        } else {
                            out.extend_from_slice(&[0xf9, 0x7c, 0x00]);
                        }
                    } else {
                        out.push(0xfa);
                        out.extend_from_slice(&f32_val.to_be_bytes());
                    }
                } else {
                    out.push(0xfb);
                    out.extend_from_slice(&f.to_be_bytes());
                }
            }
        }
        _ => {
            return Err(AcapError::Cbor(
                "unsupported CBOR value variant in deterministic encoder".into(),
            ));
        }
    }
    Ok(())
}

/// Converts a `serde_json::Value` into a `ciborium::Value` cleanly.
pub fn json_value_to_cbor(value: &serde_json::Value) -> Result<CborValue> {
    match value {
        serde_json::Value::Null => Ok(CborValue::Null),
        serde_json::Value::Bool(b) => Ok(CborValue::Bool(*b)),
        serde_json::Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                Ok(CborValue::Integer(Integer::from(u)))
            } else if let Some(i) = n.as_i64() {
                Ok(CborValue::Integer(Integer::from(i)))
            } else if let Some(f) = n.as_f64() {
                Ok(CborValue::Float(f))
            } else {
                Err(AcapError::Cbor(format!("unsupported JSON number: {n}")))
            }
        }
        serde_json::Value::String(s) => Ok(CborValue::Text(s.clone())),
        serde_json::Value::Array(arr) => {
            let items: Result<Vec<CborValue>> = arr.iter().map(json_value_to_cbor).collect();
            Ok(CborValue::Array(items?))
        }
        serde_json::Value::Object(map) => {
            let mut entries = Vec::with_capacity(map.len());
            for (k, v) in map {
                entries.push((CborValue::Text(k.clone()), json_value_to_cbor(v)?));
            }
            Ok(CborValue::Map(entries))
        }
    }
}

/// Converts a `ciborium::Value` into a `serde_json::Value`.
pub fn cbor_value_to_json(value: &CborValue) -> Result<serde_json::Value> {
    match value {
        CborValue::Null => Ok(serde_json::Value::Null),
        CborValue::Bool(b) => Ok(serde_json::Value::Bool(*b)),
        CborValue::Integer(int) => {
            let v: i128 = (*int).into();
            if let Ok(i) = i64::try_from(v) {
                Ok(serde_json::Value::Number(serde_json::Number::from(i)))
            } else if let Ok(u) = u64::try_from(v) {
                Ok(serde_json::Value::Number(serde_json::Number::from(u)))
            } else {
                Err(AcapError::Cbor("CBOR integer overflows JSON range".into()))
            }
        }
        CborValue::Float(f) => serde_json::Number::from_f64(*f)
            .map(serde_json::Value::Number)
            .ok_or_else(|| AcapError::Cbor("non-finite CBOR float cannot map to JSON".into())),
        CborValue::Text(s) => Ok(serde_json::Value::String(s.clone())),
        CborValue::Bytes(b) => Ok(serde_json::Value::String(hex::encode(b))),
        CborValue::Array(arr) => {
            let items: Result<Vec<serde_json::Value>> =
                arr.iter().map(cbor_value_to_json).collect();
            Ok(serde_json::Value::Array(items?))
        }
        CborValue::Map(entries) => {
            let mut obj = serde_json::Map::with_capacity(entries.len());
            for (k, v) in entries {
                let key = match k {
                    CborValue::Text(s) => s.clone(),
                    CborValue::Integer(i) => i128::from(*i).to_string(),
                    _ => {
                        return Err(AcapError::Cbor(
                            "expected text or integer key in CBOR map".into(),
                        ))
                    }
                };
                obj.insert(key, cbor_value_to_json(v)?);
            }
            Ok(serde_json::Value::Object(obj))
        }
        CborValue::Tag(_, inner) => cbor_value_to_json(inner),
        _ => Err(AcapError::Cbor("unsupported CBOR value for JSON".into())),
    }
}

/// Measures the exact deterministic CBOR byte length of `critical_fields` and enforces
/// the strict v1.4/v1.5 256-byte limit.
pub fn encode_and_validate_critical_fields(
    critical_fields: &BTreeMap<String, serde_json::Value>,
) -> Result<(CborValue, usize)> {
    let mut entries = Vec::with_capacity(critical_fields.len());
    for (k, v) in critical_fields {
        entries.push((CborValue::Text(k.clone()), json_value_to_cbor(v)?));
    }
    let map_val = CborValue::Map(entries);
    let encoded = encode_deterministic_cbor_value(&map_val)?;
    if encoded.len() > MAX_CRITICAL_FIELDS_CBOR_BYTES {
        return Err(AcapError::CriticalFieldsTooLarge {
            actual: encoded.len(),
            max: MAX_CRITICAL_FIELDS_CBOR_BYTES,
        });
    }
    Ok((map_val, encoded.len()))
}

/// Encodes `PrintProjectionPayload` using the v1.5 compact integer-keyed CBOR map (`1..=10`)
/// and raw 32-byte `bstr` for `envelope_sha256`.
pub fn encode_print_projection_cbor(projection: &PrintProjectionPayload) -> Result<Vec<u8>> {
    let (cf_cbor, _) = encode_and_validate_critical_fields(&projection.critical_fields)?;
    let map = CborValue::Map(vec![
        (
            CborValue::Integer(Integer::from(1u8)),
            CborValue::Text(projection.org_id.clone()),
        ),
        (
            CborValue::Integer(Integer::from(2u8)),
            CborValue::Text(projection.org_name.clone()),
        ),
        (
            CborValue::Integer(Integer::from(3u8)),
            CborValue::Text(projection.author_id.clone()),
        ),
        (
            CborValue::Integer(Integer::from(4u8)),
            CborValue::Text(projection.author_role.clone()),
        ),
        (
            CborValue::Integer(Integer::from(5u8)),
            CborValue::Text(projection.mandate_id.clone()),
        ),
        (
            CborValue::Integer(Integer::from(6u8)),
            CborValue::Text(projection.author_public_key_kid.clone()),
        ),
        (
            CborValue::Integer(Integer::from(7u8)),
            CborValue::Integer(Integer::from(projection.issued_at.timestamp())),
        ),
        (
            CborValue::Integer(Integer::from(8u8)),
            CborValue::Bytes(projection.envelope_sha256.to_vec()),
        ),
        (
            CborValue::Integer(Integer::from(9u8)),
            CborValue::Integer(Integer::from(projection.index_timestamp.timestamp())),
        ),
        (CborValue::Integer(Integer::from(10u8)), cf_cbor),
    ]);
    encode_deterministic_cbor_value(&map)
}

/// Decodes a `PrintProjectionPayload` from its v1.5 compact integer-keyed CBOR map (`1..=10`).
pub fn decode_print_projection_cbor(bytes: &[u8]) -> Result<PrintProjectionPayload> {
    let root = decode_cbor_value(bytes)?;
    let entries = match root {
        CborValue::Map(m) => m,
        _ => {
            return Err(AcapError::Cbor(
                "PrintProjection CBOR root must be a map".into(),
            ))
        }
    };

    let mut org_id: Option<String> = None;
    let mut org_name: Option<String> = None;
    let mut author_id: Option<String> = None;
    let mut author_role: Option<String> = None;
    let mut mandate_id: Option<String> = None;
    let mut author_public_key_kid: Option<String> = None;
    let mut issued_at: Option<DateTime<Utc>> = None;
    let mut envelope_sha256: Option<[u8; 32]> = None;
    let mut index_timestamp: Option<DateTime<Utc>> = None;
    let mut critical_fields: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    let mut seen_keys: std::collections::HashSet<i128> = std::collections::HashSet::new();

    for (k, v) in entries {
        let key_num: i128 = match k {
            CborValue::Integer(i) => i.into(),
            _ => {
                return Err(AcapError::Cbor(
                    "PrintProjection CBOR keys must be integers 1..=10".into(),
                ))
            }
        };
        if !seen_keys.insert(key_num) {
            return Err(AcapError::Cbor(format!(
                "duplicate integer key {key_num} in PrintProjection CBOR map"
            )));
        }
        match key_num {
            1 => org_id = Some(expect_cbor_text(v, "org_id")?),
            2 => org_name = Some(expect_cbor_text(v, "org_name")?),
            3 => author_id = Some(expect_cbor_text(v, "author_id")?),
            4 => author_role = Some(expect_cbor_text(v, "author_role")?),
            5 => mandate_id = Some(expect_cbor_text(v, "mandate_id")?),
            6 => author_public_key_kid = Some(expect_cbor_text(v, "author_public_key_kid")?),
            7 => issued_at = Some(expect_cbor_epoch_secs(v, "issued_at")?),
            8 => {
                let raw = match v {
                    CborValue::Bytes(b) => b,
                    _ => {
                        return Err(AcapError::Cbor(
                            "PrintProjection key 8 (envelope_sha256) must be bstr(32)".into(),
                        ))
                    }
                };
                let arr: [u8; 32] = raw.try_into().map_err(|_| {
                    AcapError::Cbor(
                        "PrintProjection envelope_sha256 must be exactly 32 bytes".into(),
                    )
                })?;
                envelope_sha256 = Some(arr);
            }
            9 => index_timestamp = Some(expect_cbor_epoch_secs(v, "index_timestamp")?),
            10 => {
                let cf_entries = match v {
                    CborValue::Map(m) => m,
                    _ => {
                        return Err(AcapError::Cbor(
                            "PrintProjection key 10 (critical_fields) must be a CBOR map".into(),
                        ))
                    }
                };
                for (ck, cv) in cf_entries {
                    let key_str = expect_cbor_text(ck, "critical_fields key")?;
                    if critical_fields
                        .insert(key_str.clone(), cbor_value_to_json(&cv)?)
                        .is_some()
                    {
                        return Err(AcapError::Cbor(format!(
                            "duplicate key '{key_str}' in PrintProjection critical_fields CBOR map"
                        )));
                    }
                }
            }
            _ => {
                // Unknown extension keys ignored gracefully only if well-formed
            }
        }
    }

    Ok(PrintProjectionPayload {
        org_id: org_id
            .ok_or_else(|| AcapError::Cbor("missing PrintProjection key 1 (org_id)".into()))?,
        org_name: org_name
            .ok_or_else(|| AcapError::Cbor("missing PrintProjection key 2 (org_name)".into()))?,
        author_id: author_id
            .ok_or_else(|| AcapError::Cbor("missing PrintProjection key 3 (author_id)".into()))?,
        author_role: author_role
            .ok_or_else(|| AcapError::Cbor("missing PrintProjection key 4 (author_role)".into()))?,
        mandate_id: mandate_id
            .ok_or_else(|| AcapError::Cbor("missing PrintProjection key 5 (mandate_id)".into()))?,
        author_public_key_kid: author_public_key_kid.ok_or_else(|| {
            AcapError::Cbor("missing PrintProjection key 6 (author_public_key_kid)".into())
        })?,
        issued_at: issued_at
            .ok_or_else(|| AcapError::Cbor("missing PrintProjection key 7 (issued_at)".into()))?,
        envelope_sha256: envelope_sha256.ok_or_else(|| {
            AcapError::Cbor("missing PrintProjection key 8 (envelope_sha256)".into())
        })?,
        index_timestamp: index_timestamp.ok_or_else(|| {
            AcapError::Cbor("missing PrintProjection key 9 (index_timestamp)".into())
        })?,
        critical_fields,
    })
}

fn expect_cbor_text(val: CborValue, field: &str) -> Result<String> {
    match val {
        CborValue::Text(s) => Ok(s),
        _ => Err(AcapError::Cbor(format!(
            "expected CBOR text string for {field}"
        ))),
    }
}

fn expect_cbor_epoch_secs(val: CborValue, field: &str) -> Result<DateTime<Utc>> {
    match val {
        CborValue::Integer(i) => {
            let secs = i64::try_from(i128::from(i))
                .map_err(|_| AcapError::Cbor(format!("timestamp out of range for {field}")))?;
            DateTime::from_timestamp(secs, 0)
                .ok_or_else(|| AcapError::Cbor(format!("invalid epoch seconds for {field}")))
        }
        _ => Err(AcapError::Cbor(format!(
            "expected CBOR integer epoch seconds for {field}"
        ))),
    }
}

// ============================================================================
// Fixed-Algorithm Ed25519 COSE_Sign1 (RFC 9052)
// ============================================================================

/// Result of cryptographically verifying a `COSE_Sign1` message.
#[derive(Debug, Clone)]
pub struct VerifiedCose {
    /// Key identifier (`kid`) extracted from the protected header (if present and UTF-8).
    pub kid: Option<String>,
    /// Exact raw payload bytes authenticated by the Ed25519 signature.
    pub payload: Vec<u8>,
}

/// Result of inspecting an unverified `COSE_Sign1` structure (ONLY for `inspect()` or `kid` lookup).
#[derive(Debug, Clone)]
pub struct UnverifiedCose {
    pub kid: Option<String>,
    pub payload: Vec<u8>,
}

/// Signs `payload_bytes` using Ed25519 in a tagged RFC 9052 `COSE_Sign1` envelope with
/// protected header `{ alg: EdDSA (-8), kid }` and empty external AAD.
pub fn sign_cose_sign1(payload_bytes: &[u8], secret_key: &[u8; 32], kid: &str) -> Result<Vec<u8>> {
    let secret = Zeroizing::new(*secret_key);
    let signing_key = SigningKey::from_bytes(&secret);

    let mut header_builder = HeaderBuilder::new().algorithm(iana::Algorithm::EdDSA);
    if !kid.is_empty() {
        header_builder = header_builder.key_id(kid.as_bytes().to_vec());
    }
    let protected = header_builder.build();

    let sign1 = CoseSign1Builder::new()
        .protected(protected)
        .payload(payload_bytes.to_vec())
        .create_signature(&[], |sig_structure| {
            signing_key.sign(sig_structure).to_bytes().to_vec()
        })
        .build();

    sign1
        .to_tagged_vec()
        .map_err(|e| AcapError::Crypto(format!("failed to encode COSE_Sign1: {e}")))
}

/// Verifies a `COSE_Sign1` message using the pinned Ed25519 verifying key.
///
/// Enforces:
/// 1. Strict algorithm pinning: protected `alg` MUST be `EdDSA` (`-8`), unprotected `alg` MUST be absent.
/// 2. Signature verification directly over the exact wire payload bytes BEFORE any CBOR decoding.
pub fn verify_cose_sign1(cose_bytes: &[u8], public_key: &[u8; 32]) -> Result<VerifiedCose> {
    let sign1 = parse_cose_sign1_strict_alg(cose_bytes)?;
    let verifying_key = VerifyingKey::from_bytes(public_key)
        .map_err(|e| AcapError::Crypto(format!("invalid Ed25519 public key: {e}")))?;

    sign1.verify_signature(&[], |sig_bytes, data| {
        let signature = Signature::from_slice(sig_bytes).map_err(|e| {
            AcapError::Crypto(format!("invalid Ed25519 signature length/encoding: {e}"))
        })?;
        verifying_key.verify(data, &signature).map_err(|_| {
            AcapError::Crypto("Ed25519 COSE_Sign1 signature verification failed".into())
        })
    })?;

    let payload = sign1
        .payload
        .ok_or_else(|| AcapError::Crypto("COSE_Sign1 has detached/missing payload".into()))?;
    let kid = extract_kid_from_header(&sign1.protected.header)?;

    Ok(VerifiedCose { kid, payload })
}

/// Extracts `kid` and raw payload bytes from a `COSE_Sign1` WITHOUT verifying its signature.
/// Still enforces strict `alg == EdDSA` header validation.
///
/// Callers MUST NOT trust any field parsed from `payload` until `verify_cose_sign1` succeeds!
pub fn peek_cose_sign1(cose_bytes: &[u8]) -> Result<UnverifiedCose> {
    let sign1 = parse_cose_sign1_strict_alg(cose_bytes)?;
    let payload = sign1
        .payload
        .ok_or_else(|| AcapError::Crypto("COSE_Sign1 has detached/missing payload".into()))?;
    let kid = extract_kid_from_header(&sign1.protected.header)?;
    Ok(UnverifiedCose { kid, payload })
}

fn parse_cose_sign1_strict_alg(cose_bytes: &[u8]) -> Result<CoseSign1> {
    let sign1 = CoseSign1::from_tagged_slice(cose_bytes)
        .or_else(|_| CoseSign1::from_slice(cose_bytes))
        .map_err(|e| AcapError::Crypto(format!("malformed COSE_Sign1 structure: {e}")))?;

    // Anti-algorithm-confusion guard (v1.0 §6): reject any alg != EdDSA (-8)
    match &sign1.protected.header.alg {
        Some(Algorithm::Assigned(iana::Algorithm::EdDSA)) => {}
        Some(other) => {
            return Err(AcapError::Crypto(format!(
                "rejected COSE algorithm {:?}: ACAP v1.0 strictly permits only EdDSA (-8)",
                other
            )));
        }
        None => {
            return Err(AcapError::Crypto(
                "missing protected COSE alg header: ACAP v1.0 strictly requires EdDSA (-8)".into(),
            ));
        }
    }

    if !sign1.unprotected.is_empty() {
        return Err(AcapError::Crypto(
            "COSE unprotected header must be empty (unsigned header parameters rejected)".into(),
        ));
    }

    Ok(sign1)
}

fn extract_kid_from_header(header: &coset::Header) -> Result<Option<String>> {
    if header.key_id.is_empty() {
        return Ok(None);
    }
    let s = String::from_utf8(header.key_id.clone())
        .map_err(|_| AcapError::Crypto("COSE protected kid is not valid UTF-8".into()))?;
    Ok(Some(s))
}

// ============================================================================
// High-Level TrustBundle & Mandate Sign / Verify Helpers
// ============================================================================

/// Validates and signs a `TrustBundlePayload` with the trust root's Ed25519 root key.
pub fn sign_trust_bundle(
    payload: &TrustBundlePayload,
    trust_root_secret_key: &[u8; 32],
    trust_root_kid: &str,
) -> Result<Vec<u8>> {
    payload.validate_integrity()?;
    let cbor = to_deterministic_cbor(payload)?;
    sign_cose_sign1(&cbor, trust_root_secret_key, trust_root_kid)
}

/// Verifies a `.acap-tb` `COSE_Sign1` trust bundle against the trust root's pinned public key.
/// Verifies signature over raw payload bytes BEFORE parsing CBOR.
pub fn verify_trust_bundle(
    cose_bytes: &[u8],
    trust_root_pubkey: &[u8; 32],
) -> Result<(TrustBundlePayload, Option<String>)> {
    let verified = verify_cose_sign1(cose_bytes, trust_root_pubkey)?;
    let payload: TrustBundlePayload = from_cbor(&verified.payload)?;
    payload.validate_integrity()?;
    Ok((payload, verified.kid))
}

/// Parses a `.acap-tb` `COSE_Sign1` without verifying the trust root signature (for inspection
/// or local signing when trust root pubkey is not explicitly provided).
pub fn inspect_trust_bundle_unverified(cose_bytes: &[u8]) -> Result<TrustBundlePayload> {
    let peeked = peek_cose_sign1(cose_bytes)?;
    let payload: TrustBundlePayload = from_cbor(&peeked.payload)?;
    payload.validate_integrity()?;
    Ok(payload)
}

/// Validates and signs a corporate `MandatePayload` with the organization's root private key.
pub fn sign_mandate(payload: &MandatePayload, org_root_secret_key: &[u8; 32]) -> Result<Vec<u8>> {
    if payload.mandate_id.trim().is_empty()
        || payload.org_id.trim().is_empty()
        || payload.author_id.trim().is_empty()
        || payload.author_public_key_kid.trim().is_empty()
    {
        return Err(AcapError::InvalidMandate(
            "mandate_id, org_id, author_id, and author_public_key_kid must be non-empty".into(),
        ));
    }
    if payload.expires_at <= payload.issued_at {
        return Err(AcapError::InvalidMandate(
            "mandate expires_at must be strictly after issued_at".into(),
        ));
    }
    let cbor = to_deterministic_cbor(payload)?;
    sign_cose_sign1(&cbor, org_root_secret_key, &payload.org_id)
}

/// Verifies a `.acap-mnd` `COSE_Sign1` mandate against the organization's root key registered
/// inside `trust_bundle`. Signature verification occurs on raw payload bytes BEFORE trusting fields.
pub fn verify_mandate(
    cose_bytes: &[u8],
    trust_bundle: &TrustBundlePayload,
) -> Result<(MandatePayload, OrganizationRecord)> {
    let peeked = peek_cose_sign1(cose_bytes)?;
    // Determine org_id from protected kid first (fallback to unverified payload only to locate org key).
    let candidate_org_id = if let Some(kid) = peeked.kid.as_deref() {
        kid.to_string()
    } else {
        let preview: MandatePayload = from_cbor(&peeked.payload)?;
        preview.org_id
    };

    let org = trust_bundle.find_org(&candidate_org_id).ok_or_else(|| {
        AcapError::InvalidMandate(format!(
            "organization '{candidate_org_id}' not found in trust bundle"
        ))
    })?;
    let org_root_pub = org.org_root_pubkey_bytes()?;

    // Verify COSE_Sign1 signature over raw bytes BEFORE trusting decoded payload
    let verified = verify_cose_sign1(cose_bytes, &org_root_pub)?;
    let mandate: MandatePayload = from_cbor(&verified.payload)?;

    if mandate.org_id != org.org_id {
        return Err(AcapError::InvalidMandate(format!(
            "mandate org_id '{}' does not match signing organization '{}'",
            mandate.org_id, org.org_id
        )));
    }
    if let Some(kid) = &verified.kid {
        if kid != &org.org_id {
            return Err(AcapError::InvalidMandate(format!(
                "mandate protected kid '{}' does not match org_id '{}'",
                kid, org.org_id
            )));
        }
    }
    if mandate.expires_at <= mandate.issued_at {
        return Err(AcapError::InvalidMandate(
            "mandate expires_at must be after issued_at".into(),
        ));
    }

    Ok((mandate, org.clone()))
}

/// Parses a `.acap-mnd` `COSE_Sign1` without signature verification (strictly for `inspect()`).
pub fn inspect_mandate_unverified(cose_bytes: &[u8]) -> Result<MandatePayload> {
    let peeked = peek_cose_sign1(cose_bytes)?;
    from_cbor(&peeked.payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn deterministic_cbor_sorts_keys_and_uses_minimal_ints() {
        // RFC 8949 §4.2.1: text keys sort by encoded length first, then lexicographically:
        // "a" (0x61 0x61), "b" (0x61 0x62), "aa" (0x62 0x61 0x61)
        let m1 = CborValue::Map(vec![
            (
                CborValue::Text("aa".into()),
                CborValue::Integer(Integer::from(3)),
            ),
            (
                CborValue::Text("b".into()),
                CborValue::Integer(Integer::from(2)),
            ),
            (
                CborValue::Text("a".into()),
                CborValue::Integer(Integer::from(1)),
            ),
        ]);
        let m2 = CborValue::Map(vec![
            (
                CborValue::Text("a".into()),
                CborValue::Integer(Integer::from(1)),
            ),
            (
                CborValue::Text("aa".into()),
                CborValue::Integer(Integer::from(3)),
            ),
            (
                CborValue::Text("b".into()),
                CborValue::Integer(Integer::from(2)),
            ),
        ]);
        let b1 = encode_deterministic_cbor_value(&m1).unwrap();
        let b2 = encode_deterministic_cbor_value(&m2).unwrap();
        assert_eq!(b1, b2);
        // Exact wire bytes: A3 61 'a' 01 61 'b' 02 62 'a' 'a' 03
        assert_eq!(
            b1,
            vec![0xa3, 0x61, b'a', 0x01, 0x61, b'b', 0x02, 0x62, b'a', b'a', 0x03]
        );

        // Minimal int encoding checks: 23 -> 0x17, 24 -> 0x18 0x18, -1 -> 0x20, -25 -> 0x38 0x18
        assert_eq!(
            encode_deterministic_cbor_value(&CborValue::Integer(Integer::from(23))).unwrap(),
            vec![0x17]
        );
        assert_eq!(
            encode_deterministic_cbor_value(&CborValue::Integer(Integer::from(24))).unwrap(),
            vec![0x18, 0x18]
        );
        assert_eq!(
            encode_deterministic_cbor_value(&CborValue::Integer(Integer::from(-1))).unwrap(),
            vec![0x20]
        );
        assert_eq!(
            encode_deterministic_cbor_value(&CborValue::Integer(Integer::from(-25))).unwrap(),
            vec![0x38, 0x18]
        );

        // Duplicate map key rejected
        let dup = CborValue::Map(vec![
            (
                CborValue::Text("k".into()),
                CborValue::Integer(Integer::from(1)),
            ),
            (
                CborValue::Text("k".into()),
                CborValue::Integer(Integer::from(2)),
            ),
        ]);
        assert!(encode_deterministic_cbor_value(&dup).is_err());
    }

    #[test]
    fn cose_sign1_verifies_raw_payload_without_reserialization() {
        let kp = Keypair::generate();
        // Deliberately non-canonical CBOR payload: map with unsorted keys {"z": 5 (non-minimal 0x18 0x05), "a": 1}
        let non_canonical_payload = vec![0xa2, 0x61, b'z', 0x18, 0x05, 0x61, b'a', 0x01];
        let cose = sign_cose_sign1(&non_canonical_payload, kp.secret_bytes(), "org:usr:1").unwrap();

        // Must verify directly on stored wire bytes without re-serializing!
        let verified = verify_cose_sign1(&cose, &kp.public_bytes()).unwrap();
        assert_eq!(verified.kid.as_deref(), Some("org:usr:1"));
        assert_eq!(verified.payload, non_canonical_payload);

        // Wrong key must fail
        let other = Keypair::generate();
        assert!(verify_cose_sign1(&cose, &other.public_bytes()).is_err());

        // 1-bit tamper in payload/signature must fail
        let mut tampered = cose.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(verify_cose_sign1(&tampered, &kp.public_bytes()).is_err());
    }

    #[test]
    fn cose_sign1_rejects_algorithm_confusion() {
        let kp = Keypair::generate();
        let payload = b"test-payload".to_vec();

        // 1. alg = ES256 (-7) instead of EdDSA (-8)
        let bad_alg_header = HeaderBuilder::new()
            .algorithm(iana::Algorithm::ES256)
            .key_id(b"org:usr:1".to_vec())
            .build();
        let bad_sign1 = CoseSign1Builder::new()
            .protected(bad_alg_header)
            .payload(payload.clone())
            .create_signature(&[], |data| {
                let sk = SigningKey::from_bytes(kp.secret_bytes());
                sk.sign(data).to_bytes().to_vec()
            })
            .build();
        let bad_bytes = bad_sign1.to_tagged_vec().unwrap();
        assert!(verify_cose_sign1(&bad_bytes, &kp.public_bytes()).is_err());
        assert!(peek_cose_sign1(&bad_bytes).is_err());

        // 2. Missing protected alg header (alg: none attack)
        let no_alg_header = HeaderBuilder::new().key_id(b"org:usr:1".to_vec()).build();
        let no_alg_sign1 = CoseSign1Builder::new()
            .protected(no_alg_header)
            .payload(payload.clone())
            .create_signature(&[], |data| {
                let sk = SigningKey::from_bytes(kp.secret_bytes());
                sk.sign(data).to_bytes().to_vec()
            })
            .build();
        let no_alg_bytes = no_alg_sign1.to_tagged_vec().unwrap();
        assert!(verify_cose_sign1(&no_alg_bytes, &kp.public_bytes()).is_err());

        // 3. alg smuggled in unprotected header
        let protected_ok = HeaderBuilder::new()
            .algorithm(iana::Algorithm::EdDSA)
            .build();
        let unprotected_bad = HeaderBuilder::new()
            .algorithm(iana::Algorithm::ES256)
            .build();
        let smuggled = CoseSign1Builder::new()
            .protected(protected_ok)
            .unprotected(unprotected_bad)
            .payload(payload)
            .create_signature(&[], |data| {
                let sk = SigningKey::from_bytes(kp.secret_bytes());
                sk.sign(data).to_bytes().to_vec()
            })
            .build();
        let smuggled_bytes = smuggled.to_tagged_vec().unwrap();
        assert!(verify_cose_sign1(&smuggled_bytes, &kp.public_bytes()).is_err());

        // 4. Arbitrary unsigned parameter (e.g. kid or custom label) smuggled in unprotected header
        let unprotected_smuggle = HeaderBuilder::new()
            .key_id(b"unsigned-kid".to_vec())
            .build();
        let smuggled_unprot = CoseSign1Builder::new()
            .protected(
                HeaderBuilder::new()
                    .algorithm(iana::Algorithm::EdDSA)
                    .build(),
            )
            .unprotected(unprotected_smuggle)
            .payload(b"test-payload".to_vec())
            .create_signature(&[], |data| {
                let sk = SigningKey::from_bytes(kp.secret_bytes());
                sk.sign(data).to_bytes().to_vec()
            })
            .build();
        let smuggled_unprot_bytes = smuggled_unprot.to_tagged_vec().unwrap();
        assert!(verify_cose_sign1(&smuggled_unprot_bytes, &kp.public_bytes()).is_err());
        assert!(peek_cose_sign1(&smuggled_unprot_bytes).is_err());
    }

    #[test]
    fn decode_print_projection_rejects_duplicate_integer_and_critical_field_keys() {
        let ts = Utc.with_ymd_and_hms(2026, 10, 14, 15, 0, 0).unwrap();
        let hash = sha256(b"att");
        // Manually build raw CBOR map containing duplicate integer key 1 (org_id)
        let dup_int_map = CborValue::Map(vec![
            (
                CborValue::Integer(Integer::from(1u8)),
                CborValue::Text("org_a".into()),
            ),
            (
                CborValue::Integer(Integer::from(1u8)),
                CborValue::Text("org_b".into()),
            ),
            (
                CborValue::Integer(Integer::from(2u8)),
                CborValue::Text("Org".into()),
            ),
            (
                CborValue::Integer(Integer::from(3u8)),
                CborValue::Text("usr".into()),
            ),
            (
                CborValue::Integer(Integer::from(4u8)),
                CborValue::Text("role".into()),
            ),
            (
                CborValue::Integer(Integer::from(5u8)),
                CborValue::Text("mnd".into()),
            ),
            (
                CborValue::Integer(Integer::from(6u8)),
                CborValue::Text("kid".into()),
            ),
            (
                CborValue::Integer(Integer::from(7u8)),
                CborValue::Integer(Integer::from(ts.timestamp())),
            ),
            (
                CborValue::Integer(Integer::from(8u8)),
                CborValue::Bytes(hash.to_vec()),
            ),
            (
                CborValue::Integer(Integer::from(9u8)),
                CborValue::Integer(Integer::from(ts.timestamp())),
            ),
            (
                CborValue::Integer(Integer::from(10u8)),
                CborValue::Map(vec![]),
            ),
        ]);
        let mut raw_dup = Vec::new();
        ciborium::ser::into_writer(&dup_int_map, &mut raw_dup).unwrap();
        assert!(decode_print_projection_cbor(&raw_dup).is_err());

        // Duplicate string key inside critical_fields (key 10)
        let dup_cf_map = CborValue::Map(vec![
            (
                CborValue::Integer(Integer::from(1u8)),
                CborValue::Text("org_a".into()),
            ),
            (
                CborValue::Integer(Integer::from(2u8)),
                CborValue::Text("Org".into()),
            ),
            (
                CborValue::Integer(Integer::from(3u8)),
                CborValue::Text("usr".into()),
            ),
            (
                CborValue::Integer(Integer::from(4u8)),
                CborValue::Text("role".into()),
            ),
            (
                CborValue::Integer(Integer::from(5u8)),
                CborValue::Text("mnd".into()),
            ),
            (
                CborValue::Integer(Integer::from(6u8)),
                CborValue::Text("kid".into()),
            ),
            (
                CborValue::Integer(Integer::from(7u8)),
                CborValue::Integer(Integer::from(ts.timestamp())),
            ),
            (
                CborValue::Integer(Integer::from(8u8)),
                CborValue::Bytes(hash.to_vec()),
            ),
            (
                CborValue::Integer(Integer::from(9u8)),
                CborValue::Integer(Integer::from(ts.timestamp())),
            ),
            (
                CborValue::Integer(Integer::from(10u8)),
                CborValue::Map(vec![
                    (
                        CborValue::Text("valor".into()),
                        CborValue::Text("100".into()),
                    ),
                    (
                        CborValue::Text("valor".into()),
                        CborValue::Text("999999".into()),
                    ),
                ]),
            ),
        ]);
        let mut raw_dup_cf = Vec::new();
        ciborium::ser::into_writer(&dup_cf_map, &mut raw_dup_cf).unwrap();
        assert!(decode_print_projection_cbor(&raw_dup_cf).is_err());
    }

    #[test]
    fn print_projection_compact_cbor_round_trip_and_critical_fields_cap() {
        let mut fields = BTreeMap::new();
        fields.insert("referencia".into(), serde_json::json!("CTR-2026-00812"));
        fields.insert("valor".into(), serde_json::json!("500000.00 AOA"));
        fields.insert(
            "capture_device_uuid".into(),
            serde_json::json!("dev_pc_luanda_01"),
        );

        let ts = Utc.with_ymd_and_hms(2026, 10, 14, 15, 0, 0).unwrap();
        let hash = sha256(b"attestation-cose-bytes");
        let proj = PrintProjectionPayload {
            org_id: "org_ao_5412093".into(),
            org_name: "Empresa Emissora Lda".into(),
            author_id: "usr_948201".into(),
            author_role: "Diretor Operacional".into(),
            mandate_id: "mnd_7f2a19".into(),
            author_public_key_kid: "org_ao_5412093:usr_948201:2026-10".into(),
            issued_at: ts,
            envelope_sha256: hash,
            index_timestamp: ts,
            critical_fields: fields,
        };

        let encoded = encode_print_projection_cbor(&proj).unwrap();
        // Compact wire format should stay well under 300 bytes
        assert!(
            encoded.len() < 300,
            "encoded print_projection too large: {}",
            encoded.len()
        );
        let decoded = decode_print_projection_cbor(&encoded).unwrap();
        assert_eq!(decoded, proj);

        // Exceeding 256-byte CBOR cap on critical_fields MUST fail with CriticalFieldsTooLarge
        let mut huge = BTreeMap::new();
        huge.insert("blob".into(), serde_json::json!("X".repeat(260)));
        let err = encode_and_validate_critical_fields(&huge).unwrap_err();
        assert!(
            matches!(err, AcapError::CriticalFieldsTooLarge { actual, max: 256 } if actual > 256)
        );
    }

    #[test]
    fn trust_bundle_conflict_detection_and_mandate_round_trip() {
        let dist = Keypair::generate();
        let org_kp1 = Keypair::generate();
        let org_kp2 = Keypair::generate();
        let author_kp = Keypair::generate();
        let now = Utc.with_ymd_and_hms(2026, 10, 14, 12, 0, 0).unwrap();

        let mut author_keys = BTreeMap::new();
        author_keys.insert("org_1:usr_1:2026".into(), author_kp.public_hex());

        // Conflicting tax_id with different root key rejected (v1.0 §4.1)
        let bad_bundle = TrustBundlePayload {
            version: "2026-10-14".into(),
            sequence: 1,
            issued_at: now,
            organizations: vec![
                OrganizationRecord {
                    org_id: "org_1".into(),
                    org_name: "Empresa A".into(),
                    tax_id: "5412093".into(),
                    org_root_pubkey: org_kp1.public_hex(),
                    pre_registered_author_keys: author_keys.clone(),
                },
                OrganizationRecord {
                    org_id: "org_2".into(),
                    org_name: "Impostor Ltd".into(),
                    tax_id: "5412093".into(),
                    org_root_pubkey: org_kp2.public_hex(),
                    pre_registered_author_keys: BTreeMap::new(),
                },
            ],
            revoked_kids: BTreeMap::new(),
            revoked_mandate_ids: BTreeMap::new(),
        };
        assert!(sign_trust_bundle(&bad_bundle, dist.secret_bytes(), "test-root").is_err());

        // Valid trust bundle + mandate round-trip
        let good_bundle = TrustBundlePayload {
            version: "2026-10-14".into(),
            sequence: 1,
            issued_at: now,
            organizations: vec![OrganizationRecord {
                org_id: "org_1".into(),
                org_name: "Empresa A".into(),
                tax_id: "5412093".into(),
                org_root_pubkey: org_kp1.public_hex(),
                pre_registered_author_keys: author_keys.clone(),
            }],
            revoked_kids: BTreeMap::new(),
            revoked_mandate_ids: BTreeMap::new(),
        };
        let tb_cose = sign_trust_bundle(&good_bundle, dist.secret_bytes(), "test-root").unwrap();
        let (verified_tb, kid) = verify_trust_bundle(&tb_cose, &dist.public_bytes()).unwrap();
        assert_eq!(kid.as_deref(), Some("test-root"));
        assert_eq!(verified_tb, good_bundle);

        // Legacy .acap-tb without `sequence` field verifies over raw bytes and defaults sequence to 0
        let legacy_tb_map = CborValue::Map(vec![
            (
                CborValue::Text("version".into()),
                CborValue::Text("2026-10-01-legacy".into()),
            ),
            (
                CborValue::Text("issued_at".into()),
                CborValue::Text(now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
            ),
            (
                CborValue::Text("organizations".into()),
                CborValue::Array(vec![]),
            ),
        ]);
        let legacy_tb_cbor = encode_deterministic_cbor_value(&legacy_tb_map).unwrap();
        let legacy_tb_cose =
            sign_cose_sign1(&legacy_tb_cbor, dist.secret_bytes(), "test-root").unwrap();
        let (verified_legacy, _) =
            verify_trust_bundle(&legacy_tb_cose, &dist.public_bytes()).unwrap();
        assert_eq!(verified_legacy.sequence, 0);
        assert_eq!(verified_legacy.version, "2026-10-01-legacy");

        let mnd = MandatePayload {
            mandate_id: "mnd_01".into(),
            org_id: "org_1".into(),
            author_id: "usr_1".into(),
            author_public_key_kid: "org_1:usr_1:2026".into(),
            role: "Diretor".into(),
            issued_at: now,
            expires_at: now + chrono::Duration::days(7),
            scope: "internal_audit".into(),
        };
        let mnd_cose = sign_mandate(&mnd, org_kp1.secret_bytes()).unwrap();
        let (verified_mnd, org) = verify_mandate(&mnd_cose, &verified_tb).unwrap();
        assert_eq!(verified_mnd, mnd);
        assert_eq!(org.org_id, "org_1");
    }
}
