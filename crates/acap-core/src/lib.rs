//! ACAP pure-Rust offline document signing and verification protocol library.

pub mod clock;
pub mod error;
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
