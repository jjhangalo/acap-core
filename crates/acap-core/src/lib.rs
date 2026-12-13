//! ACAP pure-Rust offline document signing and verification protocol library.

pub mod clock;
pub mod compliance;
pub mod crypto;
pub mod error;
pub mod jumbf;
pub mod model;
pub mod pdf;
pub mod qr;
pub mod store;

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

pub use qr::{
    decode_all_qr_texts_from_image, encode_print_qr_with_style, format_short_code,
    normalize_and_validate_company_logo, OpticalReadabilityReport, QrCaptionMode, QrPrintArtifact,
    QrVisualStyle, MAX_COMPANY_LOGO_PNG_BYTES, MAX_LOGO_AREA_RATIO, MIN_MODULE_SIZE_MM,
    RECOMMENDED_LOGO_AREA_RATIO, RECOMMENDED_MODULE_SIZE_MM,
};

pub use pdf::{
    create_minimal_pdf, create_pdf_with_existing_qr, create_sample_pdf, detect_existing_page_qrs,
    stamp_pdf_with_options, DetectedPageQr, PageSelection, PrintStampCaption, QrAnchor,
    QrPlacement, StampPdfOptions, DEFAULT_ANCHOR_MARGIN_MM, PT_PER_MM, QR_COLLISION_MARGIN_MM,
};

pub use compliance::{
    export_print_code, export_print_code_with_style, inspect, sign, stamp_pdf_for_print,
    stamp_pdf_for_print_with_options, verify, verify_digital, verify_printed_image, SignOutput,
    SignRequest, VerifyRequest,
};

pub use store::{
    resolve_print_projection_from_backend, FsGenerationStore, GenerationStore,
    GenerationStoreBackend, MandateRepository, StoreResolution, SyncReport, SyncState, TrustFloor,
    TrustFloorStore,
};
