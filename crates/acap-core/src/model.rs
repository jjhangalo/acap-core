//! Canonical data models for ACAP (`AuthorityEnvelope`) specifications v1.0 through v1.5.

use std::collections::{BTreeMap, HashSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::{AcapError, Result};

/// Protocol version embedded in file attestations (v1.0 §7.1).
pub const PROTOCOL_VERSION: &str = "1.0";

/// SDK engine version recorded in `VerificationResult.audit_trail.engine_version`.
pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Strict maximum CBOR-serialized size (in bytes) of `critical_fields` (v1.4 §2.1 & v1.5).
pub const MAX_CRITICAL_FIELDS_CBOR_BYTES: usize = 256;

/// Contiguous byte range `[offset, offset + length)` covered by the hard-binding hash (v1.0 §5.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteRegion {
    pub offset: u64,
    pub length: u64,
}

/// Serde helpers that serialize `[u8; 32]` as lowercase hex in human-readable formats (JSON)
/// and as raw 32-byte `bstr` in binary formats (CBOR).
pub mod serde_bytes32_hex {
    use serde::de::Error as DeError;
    use serde::{Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if serializer.is_human_readable() {
            serializer.serialize_str(&hex::encode(bytes))
        } else {
            serializer.serialize_bytes(bytes)
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            let s: String = serde::Deserialize::deserialize(deserializer)?;
            let decoded = hex::decode(&s).map_err(D::Error::custom)?;
            decoded
                .try_into()
                .map_err(|_| D::Error::custom("expected 32-byte hex string"))
        } else {
            let bytes: Vec<u8> = serde::Deserialize::deserialize(deserializer)?;
            bytes
                .try_into()
                .map_err(|_| D::Error::custom("expected 32-byte bstr"))
        }
    }
}

/// Serde helpers for `Option<[u8; 32]>` (hex in JSON, raw 32-byte `bstr` in CBOR).
pub mod serde_opt_bytes32_hex {
    use serde::de::Error as DeError;
    use serde::{Deserializer, Serializer};

    pub fn serialize<S>(opt: &Option<[u8; 32]>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match opt {
            None => serializer.serialize_none(),
            Some(bytes) => {
                if serializer.is_human_readable() {
                    serializer.serialize_some(&hex::encode(bytes))
                } else {
                    serializer.serialize_some(&ByteSlice(bytes))
                }
            }
        }
    }

    struct ByteSlice<'a>(&'a [u8]);
    impl serde::Serialize for ByteSlice<'_> {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            serializer.serialize_bytes(self.0)
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<[u8; 32]>, D::Error>
    where
        D: Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            let opt: Option<String> = serde::Deserialize::deserialize(deserializer)?;
            match opt {
                None => Ok(None),
                Some(s) => {
                    let decoded = hex::decode(&s).map_err(D::Error::custom)?;
                    let arr: [u8; 32] = decoded
                        .try_into()
                        .map_err(|_| D::Error::custom("expected 32-byte hex string"))?;
                    Ok(Some(arr))
                }
            }
        } else {
            let opt: Option<Vec<u8>> = serde::Deserialize::deserialize(deserializer)?;
            match opt {
                None => Ok(None),
                Some(bytes) => {
                    let arr: [u8; 32] = bytes
                        .try_into()
                        .map_err(|_| D::Error::custom("expected 32-byte bstr"))?;
                    Ok(Some(arr))
                }
            }
        }
    }
}

/// Serde helpers for `Vec<u8>` fields that serialize as lowercase hex strings in human-readable
/// formats (JSON) and as canonical RFC 8949 Major Type 2 byte strings (`bstr`) in binary formats
/// (CBOR), while still accepting legacy `0..=255` integer sequences on decode.
pub mod serde_vec_bytes_hex {
    use std::fmt;

    use serde::de::{Error as DeError, SeqAccess, Visitor};
    use serde::{Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if serializer.is_human_readable() {
            serializer.serialize_str(&hex::encode(bytes))
        } else {
            serializer.serialize_bytes(bytes)
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct VecBytesHexVisitor;

        impl<'de> Visitor<'de> for VecBytesHexVisitor {
            type Value = Vec<u8>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a CBOR byte string, a hex string, or a sequence of 0..=255 integers")
            }

            fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
            where
                E: DeError,
            {
                Ok(v.to_vec())
            }

            fn visit_byte_buf<E>(self, v: Vec<u8>) -> Result<Self::Value, E>
            where
                E: DeError,
            {
                Ok(v)
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: DeError,
            {
                hex::decode(v).map_err(E::custom)
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
            where
                E: DeError,
            {
                self.visit_str(&v)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let cap = seq.size_hint().unwrap_or(0).min(4096);
                let mut out = Vec::with_capacity(cap);
                while let Some(byte) = seq.next_element::<u8>()? {
                    out.push(byte);
                }
                Ok(out)
            }
        }

        deserializer.deserialize_any(VecBytesHexVisitor)
    }
}

/// Organization entry registered in a trust-root-signed `TrustBundle` (v1.0 §4.1 & v1.3 §3.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrganizationRecord {
    pub org_id: String,
    pub org_name: String,
    pub tax_id: String,
    /// Hex-encoded 32-byte Ed25519 public key of the organization's root authority.
    pub org_root_pubkey: String,
    /// Pre-registered author public keys (`kid` -> hex-encoded 32-byte Ed25519 public key).
    #[serde(default)]
    pub pre_registered_author_keys: BTreeMap<String, String>,
}

impl OrganizationRecord {
    /// Parses `org_root_pubkey` hex into a 32-byte Ed25519 verifying key array.
    pub fn org_root_pubkey_bytes(&self) -> Result<[u8; 32]> {
        decode_hex_32(&self.org_root_pubkey, "org_root_pubkey")
    }

    /// Looks up a pre-registered author public key by `kid`.
    pub fn author_pubkey_bytes(&self, kid: &str) -> Result<Option<[u8; 32]>> {
        match self.pre_registered_author_keys.get(kid) {
            Some(hex_key) => Ok(Some(decode_hex_32(hex_key, kid)?)),
            None => Ok(None),
        }
    }
}

/// Payload of a trust-root-signed `.acap-tb` Trust Bundle (v1.0 §4.2, §4.4, v1.3 §3.1, v1.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustBundlePayload {
    pub version: String,
    /// Monotonic release sequence number (`0` default for legacy `.acap-tb` compatibility; `>= 1` on newly issued bundles).
    #[serde(default)]
    pub sequence: u64,
    pub issued_at: DateTime<Utc>,
    pub organizations: Vec<OrganizationRecord>,
    /// Revoked author key identifiers mapped to effective UTC revocation timestamp (non-retroactive).
    #[serde(default)]
    pub revoked_kids: BTreeMap<String, DateTime<Utc>>,
    /// Revoked mandate identifiers mapped to effective UTC revocation timestamp (non-retroactive).
    #[serde(default)]
    pub revoked_mandate_ids: BTreeMap<String, DateTime<Utc>>,
}

impl TrustBundlePayload {
    /// Finds an organization record by `org_id`.
    pub fn find_org(&self, org_id: &str) -> Option<&OrganizationRecord> {
        self.organizations.iter().find(|o| o.org_id == org_id)
    }

    /// Resolves an author public key strictly by `org_id` and `kid` (v1.3 §2.1).
    pub fn resolve_author_pubkey(&self, org_id: &str, kid: &str) -> Result<Option<[u8; 32]>> {
        match self.find_org(org_id) {
            Some(org) => org.author_pubkey_bytes(kid),
            None => Ok(None),
        }
    }

    /// Validates v1.0 §4.1 onboarding conflict rules: rejects duplicate `org_id`, `tax_id`,
    /// or `org_name` mapped to conflicting root public keys, and checks all hex key lengths.
    pub fn validate_integrity(&self) -> Result<()> {
        let mut seen_org_ids: HashSet<&str> = HashSet::new();
        let mut tax_to_key: BTreeMap<String, &str> = BTreeMap::new();
        let mut name_to_key: BTreeMap<String, &str> = BTreeMap::new();

        for org in &self.organizations {
            if org.org_id.trim().is_empty() {
                return Err(AcapError::InvalidFormat(
                    "organization org_id cannot be empty".into(),
                ));
            }
            if !seen_org_ids.insert(org.org_id.as_str()) {
                return Err(AcapError::InvalidFormat(format!(
                    "duplicate organization org_id in trust bundle: {}",
                    org.org_id
                )));
            }
            // Validate root key hex format
            let _ = org.org_root_pubkey_bytes()?;
            for (kid, hex_key) in &org.pre_registered_author_keys {
                let _ = decode_hex_32(hex_key, kid)?;
            }

            let norm_tax = org.tax_id.trim().to_ascii_lowercase();
            if !norm_tax.is_empty() {
                if let Some(prev_key) = tax_to_key.insert(norm_tax.clone(), &org.org_root_pubkey) {
                    if !prev_key.eq_ignore_ascii_case(&org.org_root_pubkey) {
                        return Err(AcapError::InvalidFormat(format!(
                            "conflicting tax_id '{}' associated with different root keys",
                            org.tax_id
                        )));
                    }
                }
            }

            let norm_name = org.org_name.trim().to_ascii_lowercase();
            if !norm_name.is_empty() {
                if let Some(prev_key) = name_to_key.insert(norm_name, &org.org_root_pubkey) {
                    if !prev_key.eq_ignore_ascii_case(&org.org_root_pubkey) {
                        return Err(AcapError::InvalidFormat(format!(
                            "conflicting org_name '{}' associated with different root keys",
                            org.org_name
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    /// Checks whether a `kid` was revoked at or before `at` (non-retroactive per v1.0 §4.4).
    pub fn is_kid_revoked_at(&self, kid: &str, at: DateTime<Utc>) -> bool {
        self.revoked_kids
            .get(kid)
            .is_some_and(|revoked_at| at >= *revoked_at)
    }

    /// Checks whether a `mandate_id` was revoked at or before `at` (non-retroactive per v1.0 §4.4).
    pub fn is_mandate_revoked_at(&self, mandate_id: &str, at: DateTime<Utc>) -> bool {
        self.revoked_mandate_ids
            .get(mandate_id)
            .is_some_and(|revoked_at| at >= *revoked_at)
    }
}

/// Reusable corporate mandate signed by an organization's root key (v1.0 §7.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MandatePayload {
    pub mandate_id: String,
    pub org_id: String,
    pub author_id: String,
    pub author_public_key_kid: String,
    pub role: String,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub scope: String,
}

/// Document hard-binding metadata signed inside `FileAttestationPayload` (v1.0 §5.3, §7.1, §7.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentInfo {
    pub declared_format: String,
    pub hash_algorithm: String,
    pub coverage_index: Vec<ByteRegion>,
    #[serde(with = "serde_bytes32_hex")]
    pub content_hash: [u8; 32],
}

/// Per-file attestation signed by the author's Ed25519 key (v1.0 §7.1 & v1.3 §2.2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileAttestationPayload {
    pub version: String,
    pub mandate_id: String,
    pub document: DocumentInfo,
    #[serde(default)]
    pub context_claims: BTreeMap<String, serde_json::Value>,
    #[serde(with = "serde_opt_bytes32_hex", default)]
    pub predecessor_manifest_hash: Option<[u8; 32]>,
}

impl FileAttestationPayload {
    /// Extracts `context_claims.environmental_snapshot.signed_at` as UTC timestamp, if present.
    pub fn signed_at(&self) -> Option<DateTime<Utc>> {
        let env = self
            .context_claims
            .get("environmental_snapshot")?
            .as_object()?;
        let s = env.get("signed_at")?.as_str()?;
        DateTime::parse_from_rfc3339(s)
            .ok()
            .map(|dt| dt.with_timezone(&Utc))
    }

    /// Extracts `context_claims.environmental_snapshot.capture_device_uuid`, if present.
    pub fn capture_device_uuid(&self) -> Option<&str> {
        let env = self
            .context_claims
            .get("environmental_snapshot")?
            .as_object()?;
        env.get("capture_device_uuid")?.as_str()
    }
}

/// Compact canonical projection for physical printing / QR code transport (v1.2 §3, v1.4 §2.2, v1.5).
///
/// On the CBOR wire inside `print_cose`, fields are encoded with integer keys `1..=10`
/// and raw 32-byte `bstr` for `envelope_sha256` to minimize QR module density.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrintProjectionPayload {
    pub org_id: String,
    pub org_name: String,
    pub author_id: String,
    pub author_role: String,
    pub mandate_id: String,
    pub author_public_key_kid: String,
    pub issued_at: DateTime<Utc>,
    #[serde(with = "serde_bytes32_hex")]
    pub envelope_sha256: [u8; 32],
    pub index_timestamp: DateTime<Utc>,
    #[serde(default)]
    pub critical_fields: BTreeMap<String, serde_json::Value>,
}

/// Raw sibling `COSE_Sign1` blobs stored inside the JUMBF container (v1.5 §1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawEnvelopeBundle {
    pub mandate_cose: Vec<u8>,
    pub attestation_cose: Vec<u8>,
    pub print_cose: Vec<u8>,
}

/// Decoded diagnostic view of an ACAP envelope (returned by `inspect()` and `VerificationResult`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnvelopeBundle {
    pub mandate: Option<MandatePayload>,
    pub attestation: Option<FileAttestationPayload>,
    pub print_projection: Option<PrintProjectionPayload>,
    #[serde(with = "serde_opt_bytes32_hex", default)]
    pub envelope_sha256: Option<[u8; 32]>,
    pub short_code: Option<String>,
}

/// Immutable record persisted in the append-only LAN `generation_store` (v1.4 §3 & v1.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationRecord {
    #[serde(with = "serde_bytes32_hex")]
    pub envelope_sha256: [u8; 32],
    pub org_id: String,
    pub recorded_at: DateTime<Utc>,
    #[serde(with = "serde_vec_bytes_hex")]
    pub mandate_cose: Vec<u8>,
    #[serde(with = "serde_vec_bytes_hex")]
    pub attestation_cose: Vec<u8>,
    #[serde(with = "serde_vec_bytes_hex")]
    pub print_cose: Vec<u8>,
}

/// Print transport channel selector (v1.2 §7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PrintChannel {
    #[default]
    Auto,
    Qr,
    Invisible,
}

/// Top-level verification verdict (v1.0 §8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VerificationStatus {
    Valid,
    Invalid,
    Indeterminate,
}

/// Origin and transport metadata of a verification run (v1.2 §7.3 & v1.4 §4.1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerificationSource {
    /// `"digital_file"` or `"printed_scan"`.
    pub origin: String,
    /// `"jumbf_pdf"` or `"qr_code"`.
    pub channel: String,
    /// `1.0` for digital files and binary QR reads; `< 1.0` for probabilistic channels.
    pub decode_confidence: f64,
    /// `true` when full envelope audit trail is available (digital file or resolved LAN store record).
    pub index_resolved: bool,
}

/// Severity level for diagnostic advisories attached to `VerificationResult`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AdvisorySeverity {
    Info,
    Warning,
    Error,
}

/// Structured advisory emitted during verification (e.g. external org, stale LAN index, missing record).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Advisory {
    pub code: String,
    pub severity: AdvisorySeverity,
    pub message: String,
}

/// Integrity check result (v1.0 §8.1 & v1.3 §2.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrityCheck {
    pub passed: bool,
    pub coverage_exhaustive: bool,
    pub computed_hash: Option<String>,
    pub envelope_hash: Option<String>,
}

/// Author signature check result (v1.0 §8.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorSignatureCheck {
    pub passed: bool,
    pub signer_id: Option<String>,
    pub signer_kid: Option<String>,
}

/// Corporate authority check result (v1.0 §8.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorporateAuthorityCheck {
    pub passed: bool,
    pub organization_id: Option<String>,
    pub organization_name: Option<String>,
    pub mandate_id: Option<String>,
}

/// Mandate compliance check result (v1.0 §8.1 & §4.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MandateComplianceCheck {
    pub passed: bool,
    pub expired: bool,
    pub revoked: bool,
    pub context_divergences: Vec<String>,
}

/// Anti-polyglot format consistency check result (v1.0 §7.2, §8.1 & v1.3 §2.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormatConsistencyCheck {
    pub passed: bool,
    pub declared: String,
    pub detected: String,
}

/// Aggregated five-signal verification checks (v1.0 §8.1 & v1.3 §2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationChecks {
    pub integrity: IntegrityCheck,
    pub author_signature: AuthorSignatureCheck,
    pub corporate_authority: CorporateAuthorityCheck,
    pub mandate_compliance: MandateComplianceCheck,
    pub format_consistency: FormatConsistencyCheck,
}

/// Asymmetric staleness tier for the local trust bundle (v1.0 §4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum StalenessTier {
    /// 0..=30 days old: completely fresh.
    Fresh,
    /// 31..=45 days old: normal operation with routine update notice.
    ShortNotice,
    /// 46..=365 days old: stale warning; signing still allowed, verify reports `stale: true`.
    MediumStale,
    /// > 365 days old: blocks `sign()`; `verify()` remains allowed with `stale: true`.
    ExpiredForSign,
}

/// Trust bundle freshness report exposed in `VerificationResult` (v1.0 §4.3 & §8.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustDataReport {
    pub version: String,
    #[serde(default)]
    pub sequence: u64,
    pub issued_at: DateTime<Utc>,
    pub age_days: i64,
    pub stale: bool,
    pub staleness_tier: StalenessTier,
}

/// Active clock governance state recorded during signing or verification (v1.0 §4.5, v1.3 §4, v1.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ClockStatus {
    Ok,
    DriftWithinTolerance,
    AnomalyDetected,
}

/// Audit trail metadata recorded in `VerificationResult` (v1.0 §8.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditTrail {
    pub verified_at: DateTime<Utc>,
    pub engine_version: String,
    pub clock_status: ClockStatus,
}

/// Complete verification outcome matching v1.0 §8.1 + v1.2 §7.3 + v1.3 §2.4 + v1.4 §4.1.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerificationResult {
    pub status: VerificationStatus,
    pub is_valid: bool,
    pub source: VerificationSource,
    #[serde(default)]
    pub advisories: Vec<Advisory>,
    pub checks: VerificationChecks,
    pub trust_data: TrustDataReport,
    pub envelope: Option<EnvelopeBundle>,
    pub audit_trail: AuditTrail,
}

/// Helper to decode a 64-character hex string into `[u8; 32]`.
pub fn decode_hex_32(hex_str: &str, field_name: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(hex_str.trim())
        .map_err(|e| AcapError::InvalidFormat(format!("invalid hex for {field_name}: {e}")))?;
    bytes.try_into().map_err(|_| {
        AcapError::InvalidFormat(format!("expected 32 bytes (64 hex chars) for {field_name}"))
    })
}
