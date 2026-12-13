//! ACAP pure-Rust offline document signing and verification protocol library.

pub mod clock;
pub mod crypto;
pub mod error;
pub mod jumbf;
pub mod model;

pub use clock::{ClockProvider, FixedClock, SystemClock};
pub use error::{AcapError, Result};
pub use model::{
    Advisory, AdvisorySeverity, AuditTrail, AuthorSignatureCheck, ByteRegion, ClockStatus,
    CorporateAuthorityCheck, DocumentInfo, EnvelopeBundle, FileAttestationPayload,
    FormatConsistencyCheck, GenerationRecord, IntegrityCheck, MandateComplianceCheck,
    MandatePayload, OrganizationRecord, PrintChannel, PrintProjectionPayload, RawEnvelopeBundle,
    StalenessTier, TrustBundlePayload, TrustDataReport, VerificationChecks, VerificationResult,
    VerificationSource, VerificationStatus, ENGINE_VERSION, MAX_CRITICAL_FIELDS_CBOR_BYTES,
    PROTOCOL_VERSION,
};

pub use crypto::{
    inspect_mandate_unverified, inspect_trust_bundle_unverified, sign_mandate, sign_trust_bundle,
    verify_mandate, verify_trust_bundle, Keypair,
};
