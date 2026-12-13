//! Unified ACAP Compliance Engine: signing, print export/stamping, inspection, and verification
//! across digital PDF envelopes (v1.0) and printed QR captures (v1.2 through v1.6).

use std::collections::BTreeMap;

use chrono::{DateTime, Duration, SecondsFormat, Utc};

use crate::clock::{self, ClockProvider, CLOCK_DRIFT_TOLERANCE_SECS};
use crate::crypto::{
    decode_print_projection_cbor, encode_and_validate_critical_fields,
    encode_print_projection_cbor, from_cbor, inspect_mandate_unverified, peek_cose_sign1, sha256,
    sign_cose_sign1, to_deterministic_cbor, verify_cose_sign1, verify_mandate, verify_trust_bundle,
    Keypair,
};
use crate::error::{AcapError, Result};
use crate::jumbf;
use crate::model::{
    Advisory, AdvisorySeverity, AuditTrail, AuthorSignatureCheck, ClockStatus,
    CorporateAuthorityCheck, DocumentInfo, EnvelopeBundle, FileAttestationPayload,
    FormatConsistencyCheck, GenerationRecord, IntegrityCheck, MandateComplianceCheck,
    MandatePayload, PrintChannel, PrintProjectionPayload, RawEnvelopeBundle, StalenessTier,
    TrustBundlePayload, TrustDataReport, VerificationChecks, VerificationResult,
    VerificationSource, VerificationStatus, ENGINE_VERSION, PROTOCOL_VERSION,
};
use crate::pdf::{self, PrintStampCaption, StampPdfOptions};
use crate::qr::{self, OpticalReadabilityReport, QrPrintArtifact, QrVisualStyle};
use crate::store::{
    resolve_print_projection_from_backend, GenerationStoreBackend, MandateRepository,
    StoreResolution, TrustFloorStore,
};

/// Input parameters for signing a document via [`sign`].
pub struct SignRequest<'a> {
    /// Original document bytes (Milestone 1/2 supports PDF).
    pub document_bytes: &'a [u8],
    /// 32-byte Ed25519 secret key of the authorized signer (never retained beyond this call).
    pub author_private_key: &'a [u8; 32],
    /// Raw `.acap-mnd` `COSE_Sign1` corporate mandate bytes.
    pub mandate_cose: &'a [u8],
    /// Raw `.acap-tb` `COSE_Sign1` trust bundle bytes.
    pub trust_bundle_cose: &'a [u8],
    /// Pinned trust-root Ed25519 public key to cryptographically verify `trust_bundle_cose` (mandatory).
    pub trust_root_pubkey: &'a [u8; 32],
    /// Optional contextual claims (e.g. `environmental_snapshot.capture_device_uuid`).
    pub context_claims: BTreeMap<String, serde_json::Value>,
    /// Optional critical business fields for printed QR verification (`<= 256` bytes CBOR).
    pub critical_fields: BTreeMap<String, serde_json::Value>,
    /// Optional predecessor manifest SHA-256 hash for derivation chaining (v1.0 §7.3).
    pub predecessor_manifest_hash: Option<[u8; 32]>,
    /// Optional declared MIME format override (defaults to detected `"application/pdf"`).
    pub format_override: Option<String>,
    /// Optional generation-record store; when set, the signed record is persisted immediately.
    pub store: Option<&'a dyn GenerationStoreBackend>,
    /// Optional persistent `TrustFloorStore` enforcing anti-rollback (`trust_floor.json`).
    pub trust_floor: Option<&'a TrustFloorStore>,
    /// Clock provider enforcing active clock governance and staleness policy.
    pub clock: &'a dyn ClockProvider,
}

/// Output returned by [`sign`].
#[derive(Debug, Clone)]
pub struct SignOutput {
    /// Archival signed PDF bytes containing the incremental JUMBF update.
    pub signed_document: Vec<u8>,
    /// `SHA-256(attestation_cose)` identifying this envelope in the QR code and `GenerationStore`.
    pub envelope_sha256: [u8; 32],
    /// Manual Crockford Base32 short confirmation code (`ACAP-XXXX-XXXX`).
    pub short_code: String,
    /// Exact UTC timestamp injected into `environmental_snapshot.signed_at` and `print_projection.issued_at`.
    pub signed_at: DateTime<Utc>,
    /// Trust bundle freshness report at signing time.
    pub trust_data: TrustDataReport,
    /// Clock governance state at signing time.
    pub clock_status: ClockStatus,
    /// Non-blocking operational advisories (e.g., short-notice/medium staleness).
    pub advisories: Vec<Advisory>,
    /// Deterministic CBOR byte length of `critical_fields` (guaranteed `<= 256`).
    pub critical_fields_cbor_bytes: usize,
    /// Canonical deterministic CBOR bytes of [`GenerationRecord`] (with `bstr` COSE blobs),
    /// returned unconditionally so ERPs can persist it in the same ACID database transaction (v1.6 §4.3).
    pub generation_record_cbor: Vec<u8>,
}

/// Input parameters for verifying a digital PDF or captured printed image via [`verify`],
/// [`verify_digital`], or [`verify_printed_image`].
pub struct VerifyRequest<'a> {
    /// Raw bytes of a signed PDF or a captured photo/scan (PNG/JPEG) of a printed QR page.
    pub input_bytes: &'a [u8],
    /// Raw `.acap-tb` `COSE_Sign1` trust bundle bytes.
    pub trust_bundle_cose: &'a [u8],
    /// Pinned trust-root Ed25519 public key used to authenticate `trust_bundle_cose`.
    pub trust_root_pubkey: &'a [u8; 32],
    /// Optional expected contextual attributes checked for divergences (v1.3 §2.3).
    pub expected_context: BTreeMap<String, serde_json::Value>,
    /// Optional local organization ID enabling v1.4 §4.2 internal vs external QR classification.
    pub local_org_id: Option<&'a str>,
    /// Optional generation-record backend used to resolve printed QR `envelope_sha256` records.
    pub store: Option<&'a dyn GenerationStoreBackend>,
    /// Optional persistent `TrustFloorStore` enforcing anti-rollback (`trust_floor.json`).
    pub trust_floor: Option<&'a TrustFloorStore>,
    /// Optional local `MandateRepository` containing imported `.acap-mnd` files (v1.3 §3.1).
    pub mandate_repo: Option<&'a MandateRepository>,
    /// Clock provider for freshness and clock-status reporting (never blocks verification).
    pub clock: &'a dyn ClockProvider,
}

fn resolve_trust_floor(explicit_floor: Option<&TrustFloorStore>) -> Option<TrustFloorStore> {
    explicit_floor.cloned()
}

/// Signs a PDF document, unconditionally embedding `mandate_cose`, `attestation_cose`, and
/// `print_cose` inside an ISO/IEC 19566-5 JUMBF container via PDF incremental update (v1.0–v1.5).
pub fn sign(req: &SignRequest<'_>) -> Result<SignOutput> {
    // 1. Authenticate TrustBundle against the mandatory pinned trust-root key.
    let trust_bundle = verify_trust_bundle(req.trust_bundle_cose, req.trust_root_pubkey)?.0;

    // 2. Enforce persistent anti-rollback floor BEFORE staleness/clock checks so downgraded
    //    bundles always fail with TrustBundleRollbackRejected. The floor is advanced only
    //    after cryptographic verification above, so an unverified bundle cannot poison it.
    let effective_floor = resolve_trust_floor(req.trust_floor);
    if let Some(ref floor) = effective_floor {
        floor.check_against_floor(&trust_bundle)?;
    }

    // 3. Enforce clock governance & asymmetric staleness policy (may block sign())
    let (signed_at, trust_data, clock_status) =
        clock::check_signing_policy(req.clock, &trust_bundle)?;

    if let Some(ref floor) = effective_floor {
        floor.check_and_advance(&trust_bundle, signed_at)?;
    }

    let mut advisories = Vec::new();
    collect_trust_and_clock_advisories(&trust_data, clock_status, &mut advisories);

    // 4. Validate corporate mandate against trust bundle
    let (mandate, org) = verify_mandate(req.mandate_cose, &trust_bundle)?;

    if signed_at > mandate.expires_at {
        return Err(AcapError::InvalidMandate(format!(
            "mandate '{}' expired at {}",
            mandate.mandate_id,
            mandate.expires_at.to_rfc3339()
        )));
    }
    if signed_at + Duration::seconds(CLOCK_DRIFT_TOLERANCE_SECS) < mandate.issued_at {
        return Err(AcapError::InvalidMandate(format!(
            "mandate '{}' is not yet valid (starts at {})",
            mandate.mandate_id,
            mandate.issued_at.to_rfc3339()
        )));
    }
    if trust_bundle.is_mandate_revoked_at(&mandate.mandate_id, signed_at) {
        return Err(AcapError::InvalidMandate(format!(
            "mandate '{}' has been revoked in the trust bundle",
            mandate.mandate_id
        )));
    }
    if trust_bundle.is_kid_revoked_at(&mandate.author_public_key_kid, signed_at) {
        return Err(AcapError::InvalidMandate(format!(
            "author key '{}' has been revoked in the trust bundle",
            mandate.author_public_key_kid
        )));
    }

    // Confirm provided author private key matches pre-registered public key for mandate kid
    let expected_author_pub = org
        .author_pubkey_bytes(&mandate.author_public_key_kid)?
        .ok_or_else(|| {
            AcapError::InvalidMandate(format!(
                "author key '{}' is not pre-registered under organization '{}' in trust bundle",
                mandate.author_public_key_kid, org.org_id
            ))
        })?;
    let derived_keypair = Keypair::from_secret_bytes(req.author_private_key)?;
    if derived_keypair.public_bytes() != expected_author_pub {
        return Err(AcapError::Crypto(format!(
            "provided author_private_key does not match public key registered for kid '{}'",
            mandate.author_public_key_kid
        )));
    }

    // 4. Validate PDF format (anti-polyglot)
    let detected_format = pdf::detect_format(req.document_bytes);
    let declared_format = req.format_override.as_deref().unwrap_or(detected_format);
    if declared_format != pdf::PDF_MIME || !pdf::is_valid_pdf_format(req.document_bytes) {
        return Err(AcapError::InvalidFormat(format!(
            "unsupported or invalid PDF format (declared='{declared_format}', detected='{detected_format}')"
        )));
    }

    // 5. Inject environmental_snapshot.signed_at (v1.3 §2.2) and mirror capture_device_uuid (v1.3 §2.3)
    let mut context_claims = req.context_claims.clone();
    let signed_at_iso = signed_at.to_rfc3339_opts(SecondsFormat::Secs, true);
    let env_entry = context_claims
        .entry("environmental_snapshot".to_string())
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
    let env_obj = env_entry.as_object_mut().ok_or_else(|| {
        AcapError::InvalidFormat(
            "context_claims.environmental_snapshot must be a JSON object".into(),
        )
    })?;
    env_obj.insert(
        "signed_at".to_string(),
        serde_json::Value::String(signed_at_iso),
    );
    let capture_device_uuid = env_obj
        .get("capture_device_uuid")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let mut critical_fields = req.critical_fields.clone();
    if let Some(dev_uuid) = capture_device_uuid {
        critical_fields.insert(
            "capture_device_uuid".to_string(),
            serde_json::Value::String(dev_uuid),
        );
    }

    // 6. Enforce strict <= 256-byte deterministic CBOR cap on critical_fields (v1.4 §2.1 & v1.5)
    let (_, critical_fields_cbor_bytes) = encode_and_validate_critical_fields(&critical_fields)?;

    // 7. Build JUMBF superbox inside PDF incremental update with fixed-point byte-range convergence
    let (signed_document, final_jumbf) =
        pdf::embed_jumbf_incremental(req.document_bytes, |coverage_index, content_hash| {
            let attestation = FileAttestationPayload {
                version: PROTOCOL_VERSION.to_string(),
                mandate_id: mandate.mandate_id.clone(),
                document: DocumentInfo {
                    declared_format: declared_format.to_string(),
                    hash_algorithm: "SHA-256".to_string(),
                    coverage_index: coverage_index.to_vec(),
                    content_hash,
                },
                context_claims: context_claims.clone(),
                predecessor_manifest_hash: req.predecessor_manifest_hash,
            };

            let attestation_cbor = to_deterministic_cbor(&attestation)?;
            let attestation_cose = sign_cose_sign1(
                &attestation_cbor,
                req.author_private_key,
                &mandate.author_public_key_kid,
            )?;
            let envelope_sha256 = sha256(&attestation_cose);

            let print_projection = PrintProjectionPayload {
                org_id: org.org_id.clone(),
                org_name: org.org_name.clone(),
                author_id: mandate.author_id.clone(),
                author_role: mandate.role.clone(),
                mandate_id: mandate.mandate_id.clone(),
                author_public_key_kid: mandate.author_public_key_kid.clone(),
                issued_at: signed_at,
                envelope_sha256,
                index_timestamp: signed_at,
                critical_fields: critical_fields.clone(),
            };
            let print_cbor = encode_print_projection_cbor(&print_projection)?;
            let print_cose = sign_cose_sign1(
                &print_cbor,
                req.author_private_key,
                &mandate.author_public_key_kid,
            )?;

            let bundle = RawEnvelopeBundle {
                mandate_cose: req.mandate_cose.to_vec(),
                attestation_cose,
                print_cose,
            };
            jumbf::pack_jumbf(&bundle)
        })?;

    // 8. Extract finalized COSE blobs, build canonical GenerationRecord CBOR unconditionally (v1.6 §4.3),
    //    and optionally persist the record through the pluggable GenerationStoreBackend.
    let final_bundle = jumbf::unpack_jumbf(&final_jumbf)?;
    let envelope_sha256 = sha256(&final_bundle.attestation_cose);
    let short_code = qr::format_short_code(&envelope_sha256);

    let record = GenerationRecord {
        envelope_sha256,
        org_id: org.org_id.clone(),
        recorded_at: signed_at,
        mandate_cose: final_bundle.mandate_cose,
        attestation_cose: final_bundle.attestation_cose,
        print_cose: final_bundle.print_cose,
    };
    let generation_record_cbor = to_deterministic_cbor(&record)?;

    if let Some(store) = req.store {
        store.put_record(&envelope_sha256, &generation_record_cbor)?;
    }

    Ok(SignOutput {
        signed_document,
        envelope_sha256,
        short_code,
        signed_at,
        trust_data,
        clock_status,
        advisories,
        critical_fields_cbor_bytes,
        generation_record_cbor,
    })
}

/// Pure extraction of the printed QR artifact from an archival signed PDF — requires ZERO
/// private keys, and performs no new cryptographic signing (v1.2 §3.1 & §7.2).
pub fn export_print_code(
    signed_pdf_bytes: &[u8],
    _channel: PrintChannel,
) -> Result<QrPrintArtifact> {
    let extracted = pdf::extract_jumbf(signed_pdf_bytes)?;
    let bundle = jumbf::unpack_jumbf(&extracted.jumbf_bytes)?;
    let envelope_sha256 = sha256(&bundle.attestation_cose);

    // Sanity check that embedded print_projection references the exact attestation hash
    let peeked = peek_cose_sign1(&bundle.print_cose)?;
    let projection = decode_print_projection_cbor(&peeked.payload)?;
    if projection.envelope_sha256 != envelope_sha256 {
        return Err(AcapError::InvalidFormat(
            "embedded print_projection envelope_sha256 does not match SHA-256(attestation_cose)"
                .into(),
        ));
    }

    qr::encode_print_qr(&bundle.print_cose, &envelope_sha256)
}

/// Pure extraction of a v1.6 styled print QR artifact (optional center company logo + mandatory
/// 2-stage Pre-Flight Optical Readability Guard) — requires ZERO private keys.
pub fn export_print_code_with_style(
    signed_pdf_bytes: &[u8],
    style: &QrVisualStyle,
    size_mm: f64,
    center_logo_png: Option<&[u8]>,
) -> Result<(QrPrintArtifact, OpticalReadabilityReport)> {
    let extracted = pdf::extract_jumbf(signed_pdf_bytes)?;
    let bundle = jumbf::unpack_jumbf(&extracted.jumbf_bytes)?;
    let envelope_sha256 = sha256(&bundle.attestation_cose);

    let peeked = peek_cose_sign1(&bundle.print_cose)?;
    let projection = decode_print_projection_cbor(&peeked.payload)?;
    if projection.envelope_sha256 != envelope_sha256 {
        return Err(AcapError::InvalidFormat(
            "embedded print_projection envelope_sha256 does not match SHA-256(attestation_cose)"
                .into(),
        ));
    }

    qr::encode_print_qr_with_style(
        &bundle.print_cose,
        &envelope_sha256,
        style,
        size_mm,
        center_logo_png,
    )
}

/// Produces a derivative print-ready Stamped PDF with the QR code, manual short code
/// (`ACAP-XXXX-XXXX`), and issuer/author caption overlaid on Page 1 — requires ZERO private keys (v1.5 §2).
pub fn stamp_pdf_for_print(signed_pdf_bytes: &[u8]) -> Result<(Vec<u8>, QrPrintArtifact)> {
    let extracted = pdf::extract_jumbf(signed_pdf_bytes)?;
    let bundle = jumbf::unpack_jumbf(&extracted.jumbf_bytes)?;
    let envelope_sha256 = sha256(&bundle.attestation_cose);

    let peeked = peek_cose_sign1(&bundle.print_cose)?;
    let projection = decode_print_projection_cbor(&peeked.payload)?;
    if projection.envelope_sha256 != envelope_sha256 {
        return Err(AcapError::InvalidFormat(
            "embedded print_projection envelope_sha256 does not match SHA-256(attestation_cose)"
                .into(),
        ));
    }

    let qr_artifact = qr::encode_print_qr(&bundle.print_cose, &envelope_sha256)?;
    let caption = PrintStampCaption {
        short_code: qr_artifact.short_code.clone(),
        org_name: projection.org_name,
        author_role: projection.author_role,
        issued_at_iso: projection
            .issued_at
            .to_rfc3339_opts(SecondsFormat::Secs, true),
    };
    let stamped_pdf = pdf::stamp_pdf_for_print(signed_pdf_bytes, &qr_artifact.png_bytes, &caption)?;
    Ok((stamped_pdf, qr_artifact))
}

/// Produces a derivative print-ready Stamped PDF using v1.6 free placement, caption mode,
/// optional center company logo, 2-stage Pre-Flight Optical Readability Guard, and existing-QR
/// collision protection — requires ZERO private keys (v1.6 §5 & §7).
pub fn stamp_pdf_for_print_with_options(
    signed_pdf_bytes: &[u8],
    options: &StampPdfOptions,
    center_logo_png: Option<&[u8]>,
) -> Result<(Vec<u8>, QrPrintArtifact, OpticalReadabilityReport)> {
    let extracted = pdf::extract_jumbf(signed_pdf_bytes)?;
    let bundle = jumbf::unpack_jumbf(&extracted.jumbf_bytes)?;
    let envelope_sha256 = sha256(&bundle.attestation_cose);

    let peeked = peek_cose_sign1(&bundle.print_cose)?;
    let projection = decode_print_projection_cbor(&peeked.payload)?;
    if projection.envelope_sha256 != envelope_sha256 {
        return Err(AcapError::InvalidFormat(
            "embedded print_projection envelope_sha256 does not match SHA-256(attestation_cose)"
                .into(),
        ));
    }

    let (qr_artifact, report) = qr::encode_print_qr_with_style(
        &bundle.print_cose,
        &envelope_sha256,
        &options.style,
        options.placement.size_mm,
        center_logo_png,
    )?;

    let caption = PrintStampCaption {
        short_code: qr_artifact.short_code.clone(),
        org_name: projection.org_name,
        author_role: projection.author_role,
        issued_at_iso: projection
            .issued_at
            .to_rfc3339_opts(SecondsFormat::Secs, true),
    };
    let stamped_pdf =
        pdf::stamp_pdf_with_options(signed_pdf_bytes, &qr_artifact.png_bytes, &caption, options)?;
    Ok((stamped_pdf, qr_artifact, report))
}

/// Diagnostic metadata inspection without strict cryptographic verification (v1.0 §8).
///
/// Accepts either a signed PDF (`application/pdf`) or a QR image (`image/png`, `image/jpeg`).
pub fn inspect(input_bytes: &[u8]) -> Result<Option<EnvelopeBundle>> {
    let detected = pdf::detect_format(input_bytes);
    match detected {
        "application/pdf" => {
            let extracted = match pdf::extract_jumbf(input_bytes) {
                Ok(e) => e,
                Err(_) => return Ok(None),
            };
            let bundle = jumbf::unpack_jumbf(&extracted.jumbf_bytes)?;
            let envelope_sha256 = sha256(&bundle.attestation_cose);
            let short_code = qr::format_short_code(&envelope_sha256);

            let mandate = inspect_mandate_unverified(&bundle.mandate_cose).ok();
            let attestation = peek_cose_sign1(&bundle.attestation_cose)
                .ok()
                .and_then(|p| from_cbor::<FileAttestationPayload>(&p.payload).ok());
            let print_projection = peek_cose_sign1(&bundle.print_cose)
                .ok()
                .and_then(|p| decode_print_projection_cbor(&p.payload).ok());

            Ok(Some(EnvelopeBundle {
                mandate,
                attestation,
                print_projection,
                envelope_sha256: Some(envelope_sha256),
                short_code: Some(short_code),
            }))
        }
        "image/png" | "image/jpeg" => {
            let (print_cose, _) = match qr::decode_print_qr_image(input_bytes) {
                Ok(decoded) => decoded,
                Err(_) => return Ok(None),
            };
            let peeked = peek_cose_sign1(&print_cose)?;
            let projection = decode_print_projection_cbor(&peeked.payload)?;
            let short_code = qr::format_short_code(&projection.envelope_sha256);
            Ok(Some(EnvelopeBundle {
                mandate: None,
                attestation: None,
                print_projection: Some(projection.clone()),
                envelope_sha256: Some(projection.envelope_sha256),
                short_code: Some(short_code),
            }))
        }
        _ => Ok(None),
    }
}

/// Unified verification entrypoint (v1.0 §8 & v1.2 §7.2): detects whether `input_bytes` is a
/// digital PDF or a printed image (PNG/JPEG) and runs the appropriate verification pipeline.
pub fn verify(req: &VerifyRequest<'_>) -> Result<VerificationResult> {
    let detected = pdf::detect_format(req.input_bytes);
    match detected {
        "image/png" | "image/jpeg" => verify_printed_image(req),
        _ => verify_digital(req),
    }
}

/// Verifies a digital PDF document containing an embedded JUMBF `AuthorityEnvelope` (v1.0 & v1.3).
pub fn verify_digital(req: &VerifyRequest<'_>) -> Result<VerificationResult> {
    // 1. Authenticate trust bundle against pinned trust-root public key & enforce anti-rollback floor
    let (trust_bundle, _) = verify_trust_bundle(req.trust_bundle_cose, req.trust_root_pubkey)?;
    let (verified_at, trust_data, clock_status) =
        clock::check_verification_policy(req.clock, &trust_bundle);
    if let Some(floor) = resolve_trust_floor(req.trust_floor) {
        floor.check_and_advance(&trust_bundle, verified_at)?;
    }

    let mut advisories = Vec::new();
    collect_trust_and_clock_advisories(&trust_data, clock_status, &mut advisories);

    let detected_mime = pdf::detect_format(req.input_bytes).to_string();
    let valid_pdf_structure = pdf::is_valid_pdf_format(req.input_bytes);

    let source = VerificationSource {
        origin: "digital_file".to_string(),
        channel: "jumbf_pdf".to_string(),
        decode_confidence: 1.0,
        index_resolved: true,
    };
    let audit_trail = AuditTrail {
        verified_at,
        engine_version: ENGINE_VERSION.to_string(),
        clock_status,
    };

    // 2. Extract JUMBF container (attempted even on polyglot inputs so format_consistency is reported accurately)
    let extracted = match pdf::extract_jumbf(req.input_bytes) {
        Ok(ext) => ext,
        Err(e) => {
            advisories.push(Advisory {
                code: "ENVELOPE_EXTRACTION_FAILED".into(),
                severity: AdvisorySeverity::Error,
                message: e.to_string(),
            });
            return Ok(VerificationResult {
                status: VerificationStatus::Invalid,
                is_valid: false,
                source,
                advisories,
                checks: VerificationChecks {
                    integrity: IntegrityCheck {
                        passed: false,
                        coverage_exhaustive: false,
                        computed_hash: None,
                        envelope_hash: None,
                    },
                    author_signature: AuthorSignatureCheck {
                        passed: false,
                        signer_id: None,
                        signer_kid: None,
                    },
                    corporate_authority: CorporateAuthorityCheck {
                        passed: false,
                        organization_id: None,
                        organization_name: None,
                        mandate_id: None,
                    },
                    mandate_compliance: MandateComplianceCheck {
                        passed: false,
                        expired: false,
                        revoked: false,
                        context_divergences: Vec::new(),
                    },
                    format_consistency: FormatConsistencyCheck {
                        passed: false,
                        declared: pdf::PDF_MIME.to_string(),
                        detected: detected_mime,
                    },
                },
                trust_data,
                envelope: None,
                audit_trail,
            });
        }
    };

    let raw_bundle = match jumbf::unpack_jumbf(&extracted.jumbf_bytes) {
        Ok(b) => b,
        Err(e) => {
            advisories.push(Advisory {
                code: "JUMBF_INVALID".into(),
                severity: AdvisorySeverity::Error,
                message: e.to_string(),
            });
            return Ok(VerificationResult {
                status: VerificationStatus::Invalid,
                is_valid: false,
                source,
                advisories,
                checks: VerificationChecks {
                    integrity: IntegrityCheck {
                        passed: false,
                        coverage_exhaustive: false,
                        computed_hash: None,
                        envelope_hash: None,
                    },
                    author_signature: AuthorSignatureCheck {
                        passed: false,
                        signer_id: None,
                        signer_kid: None,
                    },
                    corporate_authority: CorporateAuthorityCheck {
                        passed: false,
                        organization_id: None,
                        organization_name: None,
                        mandate_id: None,
                    },
                    mandate_compliance: MandateComplianceCheck {
                        passed: false,
                        expired: false,
                        revoked: false,
                        context_divergences: Vec::new(),
                    },
                    format_consistency: FormatConsistencyCheck {
                        passed: valid_pdf_structure && detected_mime == pdf::PDF_MIME,
                        declared: pdf::PDF_MIME.to_string(),
                        detected: detected_mime,
                    },
                },
                trust_data,
                envelope: None,
                audit_trail,
            });
        }
    };

    let envelope_sha256 = sha256(&raw_bundle.attestation_cose);
    let short_code = qr::format_short_code(&envelope_sha256);

    // 3. Check corporate authority (verify Mandate COSE_Sign1 against org_root_pubkey in trust_bundle)
    let mut unknown_trust_entry = false;
    let mut verified_mandate: Option<(MandatePayload, crate::model::OrganizationRecord)> = None;
    let corporate_authority = match verify_mandate(&raw_bundle.mandate_cose, &trust_bundle) {
        Ok((mnd, org)) => {
            let check = CorporateAuthorityCheck {
                passed: true,
                organization_id: Some(org.org_id.clone()),
                organization_name: Some(org.org_name.clone()),
                mandate_id: Some(mnd.mandate_id.clone()),
            };
            verified_mandate = Some((mnd, org));
            check
        }
        Err(e) => {
            let preview = inspect_mandate_unverified(&raw_bundle.mandate_cose).ok();
            if let Some(ref p) = preview {
                if trust_bundle.find_org(&p.org_id).is_none() {
                    unknown_trust_entry = true;
                }
            }
            advisories.push(Advisory {
                code: "CORPORATE_AUTHORITY_FAILED".into(),
                severity: AdvisorySeverity::Error,
                message: e.to_string(),
            });
            CorporateAuthorityCheck {
                passed: false,
                organization_id: preview.as_ref().map(|m| m.org_id.clone()),
                organization_name: None,
                mandate_id: preview.as_ref().map(|m| m.mandate_id.clone()),
            }
        }
    };

    // 4. Check author signature (strict kid-only resolution in trust_bundle, verify raw payload BEFORE CBOR parse)
    let mut verified_attestation: Option<FileAttestationPayload> = None;
    let mut verified_print: Option<PrintProjectionPayload> = None;
    let mut print_binding_ok = false;

    let peeked_att = peek_cose_sign1(&raw_bundle.attestation_cose).ok();
    let att_kid = peeked_att.as_ref().and_then(|p| p.kid.clone());

    let author_signature = if let Some((ref mandate, ref org)) = verified_mandate {
        let kid_to_check = att_kid
            .as_deref()
            .unwrap_or(mandate.author_public_key_kid.as_str());
        if kid_to_check != mandate.author_public_key_kid {
            advisories.push(Advisory {
                code: "AUTHOR_KID_MISMATCH".into(),
                severity: AdvisorySeverity::Error,
                message: format!(
                    "attestation kid '{kid_to_check}' does not match mandate kid '{}'",
                    mandate.author_public_key_kid
                ),
            });
            AuthorSignatureCheck {
                passed: false,
                signer_id: Some(mandate.author_id.clone()),
                signer_kid: Some(kid_to_check.to_string()),
            }
        } else {
            match org.author_pubkey_bytes(kid_to_check) {
                Ok(Some(author_pub)) => {
                    match verify_cose_sign1(&raw_bundle.attestation_cose, &author_pub) {
                        Ok(verified_cose) => {
                            match from_cbor::<FileAttestationPayload>(&verified_cose.payload) {
                                Ok(att) => {
                                    let version_ok = att.version == PROTOCOL_VERSION;
                                    let mnd_match = att.mandate_id == mandate.mandate_id;
                                    if !version_ok {
                                        advisories.push(Advisory {
                                            code: "UNSUPPORTED_PROTOCOL_VERSION".into(),
                                            severity: AdvisorySeverity::Error,
                                            message: format!(
                                                "unexpected protocol version '{}'",
                                                att.version
                                            ),
                                        });
                                    }
                                    if !mnd_match {
                                        advisories.push(Advisory {
                                            code: "MANDATE_ID_MISMATCH".into(),
                                            severity: AdvisorySeverity::Error,
                                            message: format!(
                                                "attestation mandate_id '{}' != mandate '{}'",
                                                att.mandate_id, mandate.mandate_id
                                            ),
                                        });
                                    }

                                    // Also verify sibling print_cose with same author_pub
                                    if let Ok(vp) =
                                        verify_cose_sign1(&raw_bundle.print_cose, &author_pub)
                                    {
                                        if let Ok(proj) = decode_print_projection_cbor(&vp.payload)
                                        {
                                            let ts_matches = att
                                                .signed_at()
                                                .is_some_and(|st| st == proj.issued_at);
                                            let print_kid_ok = vp
                                                .kid
                                                .as_deref()
                                                .is_none_or(|k| k == mandate.author_public_key_kid);
                                            print_binding_ok = proj.envelope_sha256
                                                == envelope_sha256
                                                && proj.mandate_id == mandate.mandate_id
                                                && proj.org_id == org.org_id
                                                && proj.org_name == org.org_name
                                                && proj.author_id == mandate.author_id
                                                && proj.author_role == mandate.role
                                                && proj.author_public_key_kid
                                                    == mandate.author_public_key_kid
                                                && print_kid_ok
                                                && ts_matches;
                                            verified_print = Some(proj);
                                        }
                                    }
                                    if !print_binding_ok {
                                        advisories.push(Advisory {
                                            code: "PRINT_PROJECTION_MISMATCH".into(),
                                            severity: AdvisorySeverity::Error,
                                            message: "embedded print_cose failed signature or binding check against attestation_cose".into(),
                                        });
                                    }

                                    verified_attestation = Some(att);
                                    AuthorSignatureCheck {
                                        passed: version_ok && mnd_match && print_binding_ok,
                                        signer_id: Some(mandate.author_id.clone()),
                                        signer_kid: Some(kid_to_check.to_string()),
                                    }
                                }
                                Err(e) => {
                                    advisories.push(Advisory {
                                        code: "ATTESTATION_CBOR_INVALID".into(),
                                        severity: AdvisorySeverity::Error,
                                        message: e.to_string(),
                                    });
                                    AuthorSignatureCheck {
                                        passed: false,
                                        signer_id: Some(mandate.author_id.clone()),
                                        signer_kid: Some(kid_to_check.to_string()),
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            advisories.push(Advisory {
                                code: "AUTHOR_SIGNATURE_INVALID".into(),
                                severity: AdvisorySeverity::Error,
                                message: e.to_string(),
                            });
                            AuthorSignatureCheck {
                                passed: false,
                                signer_id: Some(mandate.author_id.clone()),
                                signer_kid: Some(kid_to_check.to_string()),
                            }
                        }
                    }
                }
                Ok(None) => {
                    unknown_trust_entry = true;
                    advisories.push(Advisory {
                        code: "UNKNOWN_AUTHOR_KEY".into(),
                        severity: AdvisorySeverity::Warning,
                        message: format!(
                            "author key '{kid_to_check}' is not registered in local trust bundle"
                        ),
                    });
                    AuthorSignatureCheck {
                        passed: false,
                        signer_id: Some(mandate.author_id.clone()),
                        signer_kid: Some(kid_to_check.to_string()),
                    }
                }
                Err(e) => {
                    advisories.push(Advisory {
                        code: "TRUST_BUNDLE_KEY_ERROR".into(),
                        severity: AdvisorySeverity::Error,
                        message: e.to_string(),
                    });
                    AuthorSignatureCheck {
                        passed: false,
                        signer_id: Some(mandate.author_id.clone()),
                        signer_kid: Some(kid_to_check.to_string()),
                    }
                }
            }
        }
    } else {
        AuthorSignatureCheck {
            passed: false,
            signer_id: None,
            signer_kid: att_kid,
        }
    };

    // Fallback diagnostic decode of attestation if signature failed (so format/integrity diagnostics populate)
    let diag_attestation = verified_attestation.clone().or_else(|| {
        peeked_att
            .as_ref()
            .and_then(|p| from_cbor::<FileAttestationPayload>(&p.payload).ok())
    });

    // 5. Check integrity (exhaustive byte-range coverage + SHA-256 hash)
    let integrity = if let Some(ref att) = diag_attestation {
        let alg_ok = att.document.hash_algorithm == "SHA-256";
        let (coverage_exhaustive, computed_hash) = pdf::verify_exhaustive_coverage(
            req.input_bytes,
            &att.document.coverage_index,
            extracted.jumbf_offset,
            extracted.jumbf_length,
        );
        let hash_matches = computed_hash == att.document.content_hash;
        if !coverage_exhaustive {
            advisories.push(Advisory {
                code: "COVERAGE_NOT_EXHAUSTIVE".into(),
                severity: AdvisorySeverity::Error,
                message: "PDF contains unaccounted bytes outside signed coverage_index (possible Shadow Attack)".into(),
            });
        }
        if !hash_matches {
            advisories.push(Advisory {
                code: "CONTENT_HASH_MISMATCH".into(),
                severity: AdvisorySeverity::Error,
                message: "computed SHA-256 over PDF bytes does not match signed content_hash"
                    .into(),
            });
        }
        IntegrityCheck {
            passed: alg_ok && coverage_exhaustive && hash_matches,
            coverage_exhaustive,
            computed_hash: Some(hex::encode(computed_hash)),
            envelope_hash: Some(hex::encode(att.document.content_hash)),
        }
    } else {
        IntegrityCheck {
            passed: false,
            coverage_exhaustive: false,
            computed_hash: None,
            envelope_hash: None,
        }
    };

    // 6. Check format consistency (anti-polyglot, v1.0 §7.2)
    let declared_format = diag_attestation
        .as_ref()
        .map(|a| a.document.declared_format.clone())
        .unwrap_or_else(|| pdf::PDF_MIME.to_string());
    let format_consistency = FormatConsistencyCheck {
        passed: valid_pdf_structure
            && detected_mime == pdf::PDF_MIME
            && declared_format == detected_mime,
        declared: declared_format,
        detected: detected_mime,
    };
    if !format_consistency.passed {
        advisories.push(Advisory {
            code: "FORMAT_INCONSISTENCY".into(),
            severity: AdvisorySeverity::Error,
            message: format!(
                "format check failed (declared='{}', detected='{}', valid_pdf={valid_pdf_structure})",
                format_consistency.declared, format_consistency.detected
            ),
        });
    }

    // 7. Check mandate compliance (validity window + non-retroactive revocation + expected_context)
    let mandate_compliance = if let (Some((ref mandate, _)), Some(ref att)) =
        (&verified_mandate, &verified_attestation)
    {
        evaluate_mandate_compliance(
            mandate,
            att.signed_at(),
            &trust_bundle,
            &req.expected_context,
            Some(&att.context_claims),
            verified_print.as_ref().map(|p| &p.critical_fields),
            &mut advisories,
        )
    } else {
        MandateComplianceCheck {
            passed: false,
            expired: false,
            revoked: false,
            context_divergences: Vec::new(),
        }
    };

    let all_passed = integrity.passed
        && author_signature.passed
        && corporate_authority.passed
        && mandate_compliance.passed
        && format_consistency.passed;

    let status = if all_passed {
        VerificationStatus::Valid
    } else if unknown_trust_entry && integrity.passed && format_consistency.passed {
        VerificationStatus::Indeterminate
    } else {
        VerificationStatus::Invalid
    };

    let envelope = EnvelopeBundle {
        mandate: verified_mandate
            .map(|(m, _)| m)
            .or_else(|| inspect_mandate_unverified(&raw_bundle.mandate_cose).ok()),
        attestation: diag_attestation,
        print_projection: verified_print.or_else(|| {
            peek_cose_sign1(&raw_bundle.print_cose)
                .ok()
                .and_then(|p| decode_print_projection_cbor(&p.payload).ok())
        }),
        envelope_sha256: Some(envelope_sha256),
        short_code: Some(short_code),
    };

    Ok(VerificationResult {
        status,
        is_valid: status == VerificationStatus::Valid,
        source,
        advisories,
        checks: VerificationChecks {
            integrity,
            author_signature,
            corporate_authority,
            mandate_compliance,
            format_consistency,
        },
        trust_data,
        envelope: Some(envelope),
        audit_trail,
    })
}

/// Verifies a captured image (PNG/JPEG photo or scan) of a printed ACAP QR code (v1.2, v1.3, v1.4).
pub fn verify_printed_image(req: &VerifyRequest<'_>) -> Result<VerificationResult> {
    // 1. Authenticate trust bundle against pinned trust-root public key & enforce anti-rollback floor
    let (trust_bundle, _) = verify_trust_bundle(req.trust_bundle_cose, req.trust_root_pubkey)?;
    let (verified_at, trust_data, clock_status) =
        clock::check_verification_policy(req.clock, &trust_bundle);
    if let Some(floor) = resolve_trust_floor(req.trust_floor) {
        floor.check_and_advance(&trust_bundle, verified_at)?;
    }

    let mut advisories = Vec::new();
    collect_trust_and_clock_advisories(&trust_data, clock_status, &mut advisories);

    let detected_mime = pdf::detect_format(req.input_bytes).to_string();
    let audit_trail = AuditTrail {
        verified_at,
        engine_version: ENGINE_VERSION.to_string(),
        clock_status,
    };

    // 2. Decode QR code from captured image
    let (print_cose_bytes, _raw_qr_text) = match qr::decode_print_qr_image(req.input_bytes) {
        Ok(decoded) => decoded,
        Err(e) => {
            advisories.push(Advisory {
                code: "QR_DECODE_FAILED".into(),
                severity: AdvisorySeverity::Error,
                message: e.to_string(),
            });
            return Ok(VerificationResult {
                status: VerificationStatus::Invalid,
                is_valid: false,
                source: VerificationSource {
                    origin: "printed_scan".into(),
                    channel: "qr_code".into(),
                    decode_confidence: 0.0,
                    index_resolved: false,
                },
                advisories,
                checks: VerificationChecks {
                    integrity: IntegrityCheck {
                        passed: false,
                        coverage_exhaustive: false,
                        computed_hash: None,
                        envelope_hash: None,
                    },
                    author_signature: AuthorSignatureCheck {
                        passed: false,
                        signer_id: None,
                        signer_kid: None,
                    },
                    corporate_authority: CorporateAuthorityCheck {
                        passed: false,
                        organization_id: None,
                        organization_name: None,
                        mandate_id: None,
                    },
                    mandate_compliance: MandateComplianceCheck {
                        passed: false,
                        expired: false,
                        revoked: false,
                        context_divergences: Vec::new(),
                    },
                    format_consistency: FormatConsistencyCheck {
                        passed: false,
                        declared: "qr_code".into(),
                        detected: detected_mime,
                    },
                },
                trust_data,
                envelope: None,
                audit_trail,
            });
        }
    };

    // 3. Peek protected header + unverified org_id/kid ONLY to locate public key in trust_bundle
    let peeked = match peek_cose_sign1(&print_cose_bytes) {
        Ok(p) => p,
        Err(e) => {
            advisories.push(Advisory {
                code: "PRINT_COSE_INVALID".into(),
                severity: AdvisorySeverity::Error,
                message: e.to_string(),
            });
            return Ok(failed_qr_result(
                detected_mime,
                advisories,
                trust_data,
                audit_trail,
                VerificationStatus::Invalid,
            ));
        }
    };
    let preview_projection = match decode_print_projection_cbor(&peeked.payload) {
        Ok(p) => p,
        Err(e) => {
            advisories.push(Advisory {
                code: "PRINT_CBOR_INVALID".into(),
                severity: AdvisorySeverity::Error,
                message: e.to_string(),
            });
            return Ok(failed_qr_result(
                detected_mime,
                advisories,
                trust_data,
                audit_trail,
                VerificationStatus::Invalid,
            ));
        }
    };

    let lookup_kid = peeked
        .kid
        .as_deref()
        .unwrap_or(preview_projection.author_public_key_kid.as_str());

    // 4. Resolve org & author public key strictly from trust_bundle (v1.3 §2.1)
    let Some(org) = trust_bundle.find_org(&preview_projection.org_id) else {
        advisories.push(Advisory {
            code: "UNKNOWN_ORGANIZATION".into(),
            severity: AdvisorySeverity::Warning,
            message: format!(
                "organization '{}' is not present in local trust bundle",
                preview_projection.org_id
            ),
        });
        return Ok(indeterminate_qr_result(
            preview_projection,
            advisories,
            trust_data,
            audit_trail,
        ));
    };

    let author_pub = match org.author_pubkey_bytes(lookup_kid)? {
        Some(pk) => pk,
        None => {
            advisories.push(Advisory {
                code: "UNKNOWN_AUTHOR_KEY".into(),
                severity: AdvisorySeverity::Warning,
                message: format!(
                    "author key '{lookup_kid}' is not pre-registered under organization '{}' in trust bundle",
                    org.org_id
                ),
            });
            return Ok(indeterminate_qr_result(
                preview_projection,
                advisories,
                trust_data,
                audit_trail,
            ));
        }
    };

    // 5. Cryptographically verify print_cose signature over raw payload bytes BEFORE trusting fields
    let verified_cose = match verify_cose_sign1(&print_cose_bytes, &author_pub) {
        Ok(v) => v,
        Err(e) => {
            advisories.push(Advisory {
                code: "PRINT_SIGNATURE_INVALID".into(),
                severity: AdvisorySeverity::Error,
                message: e.to_string(),
            });
            return Ok(failed_qr_result(
                detected_mime,
                advisories,
                trust_data,
                audit_trail,
                VerificationStatus::Invalid,
            ));
        }
    };
    let projection = decode_print_projection_cbor(&verified_cose.payload)?;

    let kid_consistent = verified_cose
        .kid
        .as_deref()
        .is_none_or(|k| k == projection.author_public_key_kid)
        && projection.org_id == org.org_id
        && projection.org_name == org.org_name;

    let author_signature = AuthorSignatureCheck {
        passed: kid_consistent,
        signer_id: Some(projection.author_id.clone()),
        signer_kid: Some(projection.author_public_key_kid.clone()),
    };
    if !kid_consistent {
        advisories.push(Advisory {
            code: "PRINT_IDENTITY_MISMATCH".into(),
            severity: AdvisorySeverity::Error,
            message: "print_projection identity fields do not match protected kid or trust bundle organization".into(),
        });
    }

    // 6. Execute v1.4 §4.2 / v1.6 §4.3 4-branch GenerationStore resolution tree
    let mut index_resolved = false;
    let mut store_tampered = false;
    let mut resolved_mandate: Option<MandatePayload> = None;
    let mut resolved_attestation: Option<FileAttestationPayload> = None;
    let mut computed_store_hash: Option<String> = None;

    let effective_backend: Option<&dyn GenerationStoreBackend> = req.store;

    if let Some(backend) = effective_backend {
        match resolve_print_projection_from_backend(backend, &projection, req.local_org_id) {
            StoreResolution::ExternalOrganization { issuer_org_id } => {
                advisories.push(Advisory {
                    code: "EXTERNAL_ORGANIZATION".into(),
                    severity: AdvisorySeverity::Info,
                    message: format!(
                        "Document issued by external organization '{}' ({issuer_org_id}). Local generation_store ignored; contact the issuing organization for full archival verification.",
                        projection.org_name
                    ),
                });
            }
            StoreResolution::InternalResolved { record } => {
                // Verify stored record's cryptographic chain against trust_bundle and QR projection
                let computed = sha256(&record.attestation_cose);
                computed_store_hash = Some(hex::encode(computed));
                let mnd_res = verify_mandate(&record.mandate_cose, &trust_bundle);
                let att_res =
                    verify_cose_sign1(&record.attestation_cose, &author_pub).and_then(|v| {
                        let att = from_cbor::<FileAttestationPayload>(&v.payload)?;
                        Ok((v.kid, att))
                    });

                match (mnd_res, att_res) {
                    (Ok((mnd, _)), Ok((att_kid, att)))
                        if computed == projection.envelope_sha256
                            && record.org_id == projection.org_id
                            && mnd.mandate_id == projection.mandate_id
                            && mnd.org_id == projection.org_id
                            && mnd.author_id == projection.author_id
                            && mnd.author_public_key_kid == projection.author_public_key_kid
                            && mnd.role == projection.author_role
                            && att_kid.as_deref()
                                == Some(projection.author_public_key_kid.as_str())
                            && att.version == PROTOCOL_VERSION
                            && att.mandate_id == projection.mandate_id
                            && att.signed_at() == Some(projection.issued_at) =>
                    {
                        index_resolved = true;
                        resolved_mandate = Some(mnd);
                        resolved_attestation = Some(att);
                    }
                    _ => {
                        store_tampered = true;
                        advisories.push(Advisory {
                            code: "STORE_RECORD_TAMPERED".into(),
                            severity: AdvisorySeverity::Error,
                            message: "generation_store record failed cryptographic consistency check against signed QR projection".into(),
                        });
                    }
                }
            }
            StoreResolution::InternalTampered { reason } => {
                store_tampered = true;
                advisories.push(Advisory {
                    code: "STORE_RECORD_TAMPERED".into(),
                    severity: AdvisorySeverity::Error,
                    message: reason,
                });
            }
            StoreResolution::InternalIndexOutdated {
                index_timestamp,
                last_sync_at,
            } => {
                advisories.push(Advisory {
                    code: "LOCAL_INDEX_OUTDATED".into(),
                    severity: AdvisorySeverity::Warning,
                    message: format!(
                        "Local generation_store is outdated (QR index_timestamp={}, last_sync={:?}); synchronize with LAN store to resolve full audit record.",
                        index_timestamp.to_rfc3339(),
                        last_sync_at.map(|t| t.to_rfc3339())
                    ),
                });
            }
            StoreResolution::InternalRecordMissing {
                index_timestamp,
                last_sync_at,
            } => {
                advisories.push(Advisory {
                    code: "RECORD_MISSING_FROM_INDEX".into(),
                    severity: AdvisorySeverity::Warning,
                    message: format!(
                        "Record missing from local generation_store despite sync at {} (after QR index_timestamp={}); issuing workstation may not have synced or data was lost.",
                        last_sync_at.to_rfc3339(),
                        index_timestamp.to_rfc3339()
                    ),
                });
            }
        }
    } else if req
        .local_org_id
        .is_some_and(|local_id| local_id != projection.org_id)
    {
        advisories.push(Advisory {
            code: "EXTERNAL_ORGANIZATION".into(),
            severity: AdvisorySeverity::Info,
            message: format!(
                "Document issued by external organization '{}' ({}). Contact the issuing organization for full archival verification.",
                projection.org_name, projection.org_id
            ),
        });
    }

    // 7. If mandate not resolved via generation_store, consult local MandateRepository (v1.3 §3.1)
    let mut corporate_authority_passed = true;
    if resolved_mandate.is_none() && !store_tampered {
        if let Some(mnd_cose) = req
            .mandate_repo
            .and_then(|repo| repo.get_cose(&projection.mandate_id))
        {
            match verify_mandate(mnd_cose, &trust_bundle) {
                Ok((mnd, _)) => {
                    let binding_ok = mnd.mandate_id == projection.mandate_id
                        && mnd.org_id == projection.org_id
                        && mnd.author_id == projection.author_id
                        && mnd.author_public_key_kid == projection.author_public_key_kid
                        && mnd.role == projection.author_role;
                    if binding_ok {
                        resolved_mandate = Some(mnd);
                    } else {
                        corporate_authority_passed = false;
                        advisories.push(Advisory {
                            code: "MANDATE_PROJECTION_MISMATCH".into(),
                            severity: AdvisorySeverity::Error,
                            message:
                                "cached mandate metadata does not match signed QR print_projection"
                                    .into(),
                        });
                    }
                }
                Err(e) => {
                    corporate_authority_passed = false;
                    advisories.push(Advisory {
                        code: "CACHED_MANDATE_INVALID".into(),
                        severity: AdvisorySeverity::Error,
                        message: e.to_string(),
                    });
                }
            }
        } else {
            advisories.push(Advisory {
                code: "MANDATE_NOT_LOCALLY_CACHED".into(),
                severity: AdvisorySeverity::Info,
                message: format!(
                    "Mandate '{}' is not cached locally; authority validated via pre-registered key and revocations in trust_bundle.",
                    projection.mandate_id
                ),
            });
        }
    }

    let corporate_authority = CorporateAuthorityCheck {
        passed: corporate_authority_passed,
        organization_id: Some(org.org_id.clone()),
        organization_name: Some(org.org_name.clone()),
        mandate_id: Some(projection.mandate_id.clone()),
    };

    // 8. Evaluate mandate compliance (validity window if mandate resolved, non-retroactive revocation, expected_context)
    let mandate_compliance = if let Some(ref mnd) = resolved_mandate {
        evaluate_mandate_compliance(
            mnd,
            Some(projection.issued_at),
            &trust_bundle,
            &req.expected_context,
            resolved_attestation.as_ref().map(|a| &a.context_claims),
            Some(&projection.critical_fields),
            &mut advisories,
        )
    } else {
        let revoked = trust_bundle
            .is_mandate_revoked_at(&projection.mandate_id, projection.issued_at)
            || trust_bundle
                .is_kid_revoked_at(&projection.author_public_key_kid, projection.issued_at);
        if !revoked {
            maybe_emit_post_sign_revocation_info(
                &trust_bundle,
                &projection.mandate_id,
                &projection.author_public_key_kid,
                projection.issued_at,
                &mut advisories,
            );
        }
        let context_divergences = check_expected_context(
            &req.expected_context,
            resolved_attestation.as_ref().map(|a| &a.context_claims),
            Some(&projection.critical_fields),
        );
        MandateComplianceCheck {
            passed: corporate_authority_passed && !revoked && context_divergences.is_empty(),
            expired: false,
            revoked,
            context_divergences,
        }
    };

    // 9. Fill checks.integrity and checks.format_consistency per v1.3 §2.4
    let env_hex = hex::encode(projection.envelope_sha256);
    let integrity = IntegrityCheck {
        passed: !store_tampered,
        coverage_exhaustive: !store_tampered,
        computed_hash: computed_store_hash.or_else(|| Some(env_hex.clone())),
        envelope_hash: Some(env_hex),
    };
    let format_consistency = FormatConsistencyCheck {
        passed: detected_mime == "image/png" || detected_mime == "image/jpeg",
        declared: "qr_code".to_string(),
        detected: format!("qr_code ({detected_mime})"),
    };

    // Mandatory anti-transplant visual confirmation advisory (v1.2 §6)
    advisories.push(Advisory {
        code: "VISUAL_CONFIRMATION_REQUIRED".into(),
        severity: AdvisorySeverity::Info,
        message: "Compare decoded issuer, author, date, and critical_fields visually against the printed sheet to prevent QR transplant fraud.".into(),
    });

    let all_passed = integrity.passed
        && author_signature.passed
        && corporate_authority.passed
        && mandate_compliance.passed
        && format_consistency.passed;

    let status = if all_passed {
        VerificationStatus::Valid
    } else {
        VerificationStatus::Invalid
    };

    let short_code = qr::format_short_code(&projection.envelope_sha256);
    let envelope = EnvelopeBundle {
        mandate: resolved_mandate,
        attestation: resolved_attestation,
        print_projection: Some(projection.clone()),
        envelope_sha256: Some(projection.envelope_sha256),
        short_code: Some(short_code),
    };

    Ok(VerificationResult {
        status,
        is_valid: status == VerificationStatus::Valid,
        source: VerificationSource {
            origin: "printed_scan".to_string(),
            channel: "qr_code".to_string(),
            decode_confidence: 1.0,
            index_resolved,
        },
        advisories,
        checks: VerificationChecks {
            integrity,
            author_signature,
            corporate_authority,
            mandate_compliance,
            format_consistency,
        },
        trust_data,
        envelope: Some(envelope),
        audit_trail,
    })
}

fn evaluate_mandate_compliance(
    mandate: &MandatePayload,
    signed_at: Option<DateTime<Utc>>,
    trust_bundle: &TrustBundlePayload,
    expected_context: &BTreeMap<String, serde_json::Value>,
    context_claims: Option<&BTreeMap<String, serde_json::Value>>,
    critical_fields: Option<&BTreeMap<String, serde_json::Value>>,
    advisories: &mut Vec<Advisory>,
) -> MandateComplianceCheck {
    let Some(at) = signed_at else {
        advisories.push(Advisory {
            code: "MISSING_SIGNED_AT".into(),
            severity: AdvisorySeverity::Error,
            message: "document attestation is missing environmental_snapshot.signed_at".into(),
        });
        return MandateComplianceCheck {
            passed: false,
            expired: false,
            revoked: false,
            context_divergences: Vec::new(),
        };
    };

    let expired = at > mandate.expires_at
        || (at + Duration::seconds(CLOCK_DRIFT_TOLERANCE_SECS)) < mandate.issued_at;
    let revoked = trust_bundle.is_mandate_revoked_at(&mandate.mandate_id, at)
        || trust_bundle.is_kid_revoked_at(&mandate.author_public_key_kid, at);

    if !revoked {
        maybe_emit_post_sign_revocation_info(
            trust_bundle,
            &mandate.mandate_id,
            &mandate.author_public_key_kid,
            at,
            advisories,
        );
    }

    let context_divergences =
        check_expected_context(expected_context, context_claims, critical_fields);

    MandateComplianceCheck {
        passed: !expired && !revoked && context_divergences.is_empty(),
        expired,
        revoked,
        context_divergences,
    }
}

fn maybe_emit_post_sign_revocation_info(
    trust_bundle: &TrustBundlePayload,
    mandate_id: &str,
    kid: &str,
    signed_at: DateTime<Utc>,
    advisories: &mut Vec<Advisory>,
) {
    if let Some(rev_at) = trust_bundle.revoked_mandate_ids.get(mandate_id) {
        if signed_at < *rev_at {
            advisories.push(Advisory {
                code: "POST_SIGN_REVOCATION_NOTICE".into(),
                severity: AdvisorySeverity::Info,
                message: format!(
                    "Mandate '{mandate_id}' was revoked at {}, after this document was signed at {} (non-retroactive per v1.0 §4.4).",
                    rev_at.to_rfc3339(),
                    signed_at.to_rfc3339()
                ),
            });
        }
    }
    if let Some(rev_at) = trust_bundle.revoked_kids.get(kid) {
        if signed_at < *rev_at {
            advisories.push(Advisory {
                code: "POST_SIGN_KEY_REVOCATION_NOTICE".into(),
                severity: AdvisorySeverity::Info,
                message: format!(
                    "Author key '{kid}' was revoked at {}, after this document was signed at {} (non-retroactive per v1.0 §4.4).",
                    rev_at.to_rfc3339(),
                    signed_at.to_rfc3339()
                ),
            });
        }
    }
}

fn check_expected_context(
    expected_context: &BTreeMap<String, serde_json::Value>,
    context_claims: Option<&BTreeMap<String, serde_json::Value>>,
    critical_fields: Option<&BTreeMap<String, serde_json::Value>>,
) -> Vec<String> {
    let mut divergences = Vec::new();
    for (key, expected_val) in expected_context {
        let actual_val = lookup_context_value(key, context_claims, critical_fields);
        match actual_val {
            Some(v) if v == expected_val => {}
            Some(v) => divergences.push(format!(
                "context '{key}' mismatch: expected {expected_val}, found {v}"
            )),
            None => divergences.push(format!("expected context '{key}' missing from document")),
        }
    }
    divergences
}

fn lookup_context_value<'a>(
    key: &str,
    context_claims: Option<&'a BTreeMap<String, serde_json::Value>>,
    critical_fields: Option<&'a BTreeMap<String, serde_json::Value>>,
) -> Option<&'a serde_json::Value> {
    if let Some(claims) = context_claims {
        if let Some(v) = claims.get(key) {
            return Some(v);
        }
        if let Some(env) = claims
            .get("environmental_snapshot")
            .and_then(|v| v.as_object())
        {
            if let Some(v) = env.get(key) {
                return Some(v);
            }
        }
    }
    if let Some(cf) = critical_fields {
        if let Some(v) = cf.get(key) {
            return Some(v);
        }
    }
    None
}

fn collect_trust_and_clock_advisories(
    trust_data: &TrustDataReport,
    clock_status: ClockStatus,
    advisories: &mut Vec<Advisory>,
) {
    match trust_data.staleness_tier {
        StalenessTier::Fresh => {}
        StalenessTier::ShortNotice => advisories.push(Advisory {
            code: "TRUST_BUNDLE_UPDATE_NOTICE".into(),
            severity: AdvisorySeverity::Info,
            message: format!(
                "Local trust bundle is {} days old; schedule a routine assisted update.",
                trust_data.age_days
            ),
        }),
        StalenessTier::MediumStale => advisories.push(Advisory {
            code: "TRUST_BUNDLE_STALE".into(),
            severity: AdvisorySeverity::Warning,
            message: format!(
                "Local trust bundle is {} days old (stale); contact a recognized technician for reinstallation.",
                trust_data.age_days
            ),
        }),
        StalenessTier::ExpiredForSign => advisories.push(Advisory {
            code: "TRUST_BUNDLE_EXPIRED_FOR_SIGNING".into(),
            severity: AdvisorySeverity::Warning,
            message: format!(
                "Local trust bundle is {} days old (> 365d). Signing is blocked, but verification remains active.",
                trust_data.age_days
            ),
        }),
    }

    match clock_status {
        ClockStatus::Ok => {}
        ClockStatus::DriftWithinTolerance => advisories.push(Advisory {
            code: "CLOCK_DRIFT_WITHIN_TOLERANCE".into(),
            severity: AdvisorySeverity::Info,
            message: "System clock is slightly behind trust bundle issuance timestamp but within ±300s tolerance.".into(),
        }),
        ClockStatus::AnomalyDetected => advisories.push(Advisory {
            code: "CLOCK_ANOMALY_DETECTED".into(),
            severity: AdvisorySeverity::Warning,
            message: "System date/time alteration detected; correct the system clock (verification remains allowed).".into(),
        }),
    }
}

fn failed_qr_result(
    detected_mime: String,
    advisories: Vec<Advisory>,
    trust_data: TrustDataReport,
    audit_trail: AuditTrail,
    status: VerificationStatus,
) -> VerificationResult {
    VerificationResult {
        status,
        is_valid: false,
        source: VerificationSource {
            origin: "printed_scan".into(),
            channel: "qr_code".into(),
            decode_confidence: 1.0,
            index_resolved: false,
        },
        advisories,
        checks: VerificationChecks {
            integrity: IntegrityCheck {
                passed: false,
                coverage_exhaustive: false,
                computed_hash: None,
                envelope_hash: None,
            },
            author_signature: AuthorSignatureCheck {
                passed: false,
                signer_id: None,
                signer_kid: None,
            },
            corporate_authority: CorporateAuthorityCheck {
                passed: false,
                organization_id: None,
                organization_name: None,
                mandate_id: None,
            },
            mandate_compliance: MandateComplianceCheck {
                passed: false,
                expired: false,
                revoked: false,
                context_divergences: Vec::new(),
            },
            format_consistency: FormatConsistencyCheck {
                passed: detected_mime == "image/png" || detected_mime == "image/jpeg",
                declared: "qr_code".into(),
                detected: format!("qr_code ({detected_mime})"),
            },
        },
        trust_data,
        envelope: None,
        audit_trail,
    }
}

fn indeterminate_qr_result(
    projection: PrintProjectionPayload,
    advisories: Vec<Advisory>,
    trust_data: TrustDataReport,
    audit_trail: AuditTrail,
) -> VerificationResult {
    let env_hex = hex::encode(projection.envelope_sha256);
    let short_code = qr::format_short_code(&projection.envelope_sha256);
    VerificationResult {
        status: VerificationStatus::Indeterminate,
        is_valid: false,
        source: VerificationSource {
            origin: "printed_scan".into(),
            channel: "qr_code".into(),
            decode_confidence: 1.0,
            index_resolved: false,
        },
        advisories,
        checks: VerificationChecks {
            integrity: IntegrityCheck {
                passed: true,
                coverage_exhaustive: true,
                computed_hash: Some(env_hex.clone()),
                envelope_hash: Some(env_hex),
            },
            author_signature: AuthorSignatureCheck {
                passed: false,
                signer_id: Some(projection.author_id.clone()),
                signer_kid: Some(projection.author_public_key_kid.clone()),
            },
            corporate_authority: CorporateAuthorityCheck {
                passed: false,
                organization_id: Some(projection.org_id.clone()),
                organization_name: Some(projection.org_name.clone()),
                mandate_id: Some(projection.mandate_id.clone()),
            },
            mandate_compliance: MandateComplianceCheck {
                passed: false,
                expired: false,
                revoked: false,
                context_divergences: Vec::new(),
            },
            format_consistency: FormatConsistencyCheck {
                passed: true,
                declared: "qr_code".into(),
                detected: "qr_code".into(),
            },
        },
        trust_data,
        envelope: Some(EnvelopeBundle {
            mandate: None,
            attestation: None,
            print_projection: Some(projection.clone()),
            envelope_sha256: Some(projection.envelope_sha256),
            short_code: Some(short_code),
        }),
        audit_trail,
    }
}
