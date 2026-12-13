//! M6 round-trip, tamper, printed-QR, revocation, trust-floor and backend tests
//! at the public `acap_core::compliance` seam.

use std::collections::BTreeMap;
use std::sync::RwLock;

use acap_core::compliance::{
    export_print_code, inspect, sign, stamp_pdf_for_print, verify, verify_digital,
    verify_printed_image, SignOutput, SignRequest, VerifyRequest,
};
use acap_core::{
    sign_mandate, sign_trust_bundle, FixedClock, FsGenerationStore, GenerationStoreBackend,
    Keypair, MandatePayload, MandateRepository, OrganizationRecord, PrintChannel,
    TrustBundlePayload, TrustFloorStore, VerificationStatus,
};
use chrono::{DateTime, Duration, TimeZone, Utc};

const KID: &str = "org_test:usr_1:2026-10";

#[allow(dead_code)]
struct Fixture {
    root_kp: Keypair,
    root_pub: [u8; 32],
    org_kp: Keypair,
    author_kp: Keypair,
    org_id: String,
    t0: DateTime<Utc>,
    bundle: TrustBundlePayload,
    bundle_cose: Vec<u8>,
    mandate: MandatePayload,
    mandate_cose: Vec<u8>,
    sample_pdf: Vec<u8>,
}

fn bundle_payload(
    fx_t0: DateTime<Utc>,
    author_pub_hex: String,
    org_pub_hex: String,
) -> TrustBundlePayload {
    let mut keys = BTreeMap::new();
    keys.insert(KID.to_string(), author_pub_hex);
    TrustBundlePayload {
        version: "2026-10-14".into(),
        sequence: 1,
        issued_at: fx_t0,
        organizations: vec![OrganizationRecord {
            org_id: "org_test".into(),
            org_name: "Test Issuer Lda".into(),
            tax_id: "5412093".into(),
            org_root_pubkey: org_pub_hex,
            pre_registered_author_keys: keys,
        }],
        revoked_kids: BTreeMap::new(),
        revoked_mandate_ids: BTreeMap::new(),
    }
}

impl Fixture {
    fn new() -> Self {
        let root_kp = Keypair::generate();
        let org_kp = Keypair::generate();
        let author_kp = Keypair::generate();
        let t0 = Utc.with_ymd_and_hms(2026, 10, 14, 12, 0, 0).unwrap();
        let bundle = bundle_payload(t0, author_kp.public_hex(), org_kp.public_hex());
        let bundle_cose = sign_trust_bundle(&bundle, root_kp.secret_bytes(), "test-root").unwrap();
        let mandate = MandatePayload {
            mandate_id: "mnd_test_1".into(),
            org_id: "org_test".into(),
            author_id: "usr_1".into(),
            author_public_key_kid: KID.into(),
            role: "Director".into(),
            issued_at: t0,
            expires_at: t0 + Duration::days(3650),
            scope: "internal_audit".into(),
        };
        let mandate_cose = sign_mandate(&mandate, org_kp.secret_bytes()).unwrap();
        let sample_pdf = acap_core::pdf::create_sample_pdf(
            "Contrato Comercial ACAP",
            &["Referencia: CTR-2026-00812", "Valor: 500000.00 AOA"],
        )
        .unwrap();
        Self {
            root_pub: root_kp.public_bytes(),
            root_kp,
            org_kp,
            author_kp,
            org_id: "org_test".into(),
            t0,
            bundle,
            bundle_cose,
            mandate,
            mandate_cose,
            sample_pdf,
        }
    }

    fn bundle_with_revocation(
        &self,
        kid_rev_at: Option<DateTime<Utc>>,
        mnd_rev_at: Option<DateTime<Utc>>,
    ) -> Vec<u8> {
        let mut b = self.bundle.clone();
        if let Some(at) = kid_rev_at {
            b.revoked_kids.insert(KID.into(), at);
        }
        if let Some(at) = mnd_rev_at {
            b.revoked_mandate_ids.insert("mnd_test_1".into(), at);
        }
        sign_trust_bundle(&b, self.root_kp.secret_bytes(), "test-root").unwrap()
    }

    fn sign_at(
        &self,
        at: DateTime<Utc>,
        bundle_cose: &[u8],
        store: Option<&dyn GenerationStoreBackend>,
    ) -> SignOutput {
        let mut ctx = BTreeMap::new();
        ctx.insert(
            "environmental_snapshot".into(),
            serde_json::json!({"capture_device_uuid": "dev_test_01"}),
        );
        let mut crit = BTreeMap::new();
        crit.insert("referencia".into(), serde_json::json!("CTR-2026-00812"));
        let clock = FixedClock::new(at);
        sign(&SignRequest {
            document_bytes: &self.sample_pdf,
            author_private_key: self.author_kp.secret_bytes(),
            mandate_cose: &self.mandate_cose,
            trust_bundle_cose: bundle_cose,
            trust_root_pubkey: &self.root_pub,
            context_claims: ctx,
            critical_fields: crit,
            predecessor_manifest_hash: None,
            format_override: None,
            store,
            trust_floor: None,
            clock: &clock,
        })
        .unwrap()
    }

    fn verify_req<'a>(
        &'a self,
        input: &'a [u8],
        bundle_cose: &'a [u8],
        clock: &'a FixedClock,
    ) -> VerifyRequest<'a> {
        VerifyRequest {
            input_bytes: input,
            trust_bundle_cose: bundle_cose,
            trust_root_pubkey: &self.root_pub,
            expected_context: BTreeMap::new(),
            local_org_id: None,
            store: None,
            trust_floor: None,
            mandate_repo: None,
            clock,
        }
    }
}

fn has_code(result: &acap_core::VerificationResult, code: &str) -> bool {
    result.advisories.iter().any(|a| a.code == code)
}

#[test]
fn digital_sign_verify_tamper_and_context_divergence() {
    let fx = Fixture::new();
    let dir = tempfile::tempdir().unwrap();
    let store = FsGenerationStore::open(dir.path()).unwrap();
    let out = fx.sign_at(fx.t0 + Duration::days(1), &fx.bundle_cose, Some(&store));
    assert!(out.short_code.starts_with("ACAP-"));
    assert!(out.critical_fields_cbor_bytes <= 256);
    let stored = store
        .get_record(&out.envelope_sha256)
        .unwrap()
        .expect("record persisted on sign");
    assert_eq!(stored, out.generation_record_cbor);

    let inspected = inspect(&out.signed_document).unwrap().unwrap();
    assert_eq!(inspected.envelope_sha256, Some(out.envelope_sha256));
    assert_eq!(inspected.print_projection.unwrap().org_id, fx.org_id);

    let clock = FixedClock::new(fx.t0 + Duration::days(2));
    let mut req = fx.verify_req(&out.signed_document, &fx.bundle_cose, &clock);
    req.store = Some(&store);
    req.local_org_id = Some(&fx.org_id);
    req.expected_context.insert(
        "capture_device_uuid".into(),
        serde_json::json!("dev_test_01"),
    );
    let res = verify(&req).unwrap();
    assert!(res.is_valid, "advisories: {:?}", res.advisories);
    assert_eq!(res.status, VerificationStatus::Valid);

    // Context divergence fails mandate compliance.
    let clock = FixedClock::new(fx.t0 + Duration::days(2));
    let mut req = fx.verify_req(&out.signed_document, &fx.bundle_cose, &clock);
    req.expected_context.insert(
        "capture_device_uuid".into(),
        serde_json::json!("other_device"),
    );
    let res = verify_digital(&req).unwrap();
    assert!(!res.is_valid);
    assert!(!res.checks.mandate_compliance.context_divergences.is_empty());

    // 1-byte body tamper fails integrity.
    let mut flipped = out.signed_document.clone();
    flipped[100] ^= 0x01;
    let clock = FixedClock::new(fx.t0 + Duration::days(2));
    let req = fx.verify_req(&flipped, &fx.bundle_cose, &clock);
    let res = verify_digital(&req).unwrap();
    assert!(!res.is_valid && !res.checks.integrity.passed);

    // Trailing byte after %%EOF fails exhaustive coverage.
    let mut shadow = out.signed_document.clone();
    shadow.push(b' ');
    let clock = FixedClock::new(fx.t0 + Duration::days(2));
    let req = fx.verify_req(&shadow, &fx.bundle_cose, &clock);
    let res = verify_digital(&req).unwrap();
    assert!(!res.is_valid && !res.checks.integrity.coverage_exhaustive);

    // Print export requires zero private keys.
    let art = export_print_code(&out.signed_document, PrintChannel::Auto).unwrap();
    assert_eq!(art.short_code, out.short_code);
    let (stamped, _) = stamp_pdf_for_print(&out.signed_document).unwrap();
    assert!(lopdf::Document::load_mem(&stamped).is_ok());
}

#[test]
fn printed_qr_external_internal_outdated_missing_and_tampered_store() {
    let fx = Fixture::new();
    let dir = tempfile::tempdir().unwrap();
    let store = FsGenerationStore::open(dir.path()).unwrap();
    let out = fx.sign_at(fx.t0 + Duration::days(1), &fx.bundle_cose, Some(&store));
    let art = export_print_code(&out.signed_document, PrintChannel::Auto).unwrap();
    let at = fx.t0 + Duration::days(2);

    // Internal resolved via filesystem store.
    let clock = FixedClock::new(at);
    let mut req = fx.verify_req(&art.png_bytes, &fx.bundle_cose, &clock);
    req.store = Some(&store);
    req.local_org_id = Some(&fx.org_id);
    let res = verify_printed_image(&req).unwrap();
    assert!(res.is_valid, "advisories: {:?}", res.advisories);
    assert!(res.source.index_resolved);
    assert!(res.envelope.unwrap().attestation.is_some());

    // External organization: no local resolution needed, still valid via trust bundle.
    let clock = FixedClock::new(at);
    let req = fx.verify_req(&art.png_bytes, &fx.bundle_cose, &clock);
    let res = verify_printed_image(&req).unwrap();
    assert!(!has_code(&res, "STORE_RECORD_TAMPERED"));

    // Index outdated: fresh empty store, never synced.
    let empty_dir = tempfile::tempdir().unwrap();
    let empty = FsGenerationStore::open(empty_dir.path()).unwrap();
    let clock = FixedClock::new(at);
    let mut req = fx.verify_req(&art.png_bytes, &fx.bundle_cose, &clock);
    req.store = Some(&empty);
    req.local_org_id = Some(&fx.org_id);
    let res = verify_printed_image(&req).unwrap();
    assert!(
        has_code(&res, "LOCAL_INDEX_OUTDATED"),
        "{:?}",
        res.advisories
    );

    // Record missing despite sync after index timestamp.
    empty
        .record_sync_timestamp(fx.t0 + Duration::days(3), None)
        .unwrap();
    let clock = FixedClock::new(at);
    let mut req = fx.verify_req(&art.png_bytes, &fx.bundle_cose, &clock);
    req.store = Some(&empty);
    req.local_org_id = Some(&fx.org_id);
    let res = verify_printed_image(&req).unwrap();
    assert!(
        has_code(&res, "RECORD_MISSING_FROM_INDEX"),
        "{:?}",
        res.advisories
    );

    // Tampered store record -> invalid + STORE_RECORD_TAMPERED.
    std::fs::write(
        store.record_path(&out.envelope_sha256),
        b"tampered-record-bytes",
    )
    .unwrap();
    let clock = FixedClock::new(at);
    let mut req = fx.verify_req(&art.png_bytes, &fx.bundle_cose, &clock);
    req.store = Some(&store);
    req.local_org_id = Some(&fx.org_id);
    let res = verify_printed_image(&req).unwrap();
    assert!(!res.is_valid);
    assert!(has_code(&res, "STORE_RECORD_TAMPERED"));
}

#[test]
fn expired_bundle_blocks_sign_but_not_verify() {
    let fx = Fixture::new();
    let signed_at = fx.t0 + Duration::days(1);
    let out = fx.sign_at(signed_at, &fx.bundle_cose, None);
    let late = fx.t0 + Duration::days(400);

    let clock = FixedClock::new(late);
    let req = SignRequest {
        document_bytes: &fx.sample_pdf,
        author_private_key: fx.author_kp.secret_bytes(),
        mandate_cose: &fx.mandate_cose,
        trust_bundle_cose: &fx.bundle_cose,
        trust_root_pubkey: &fx.root_pub,
        context_claims: BTreeMap::new(),
        critical_fields: BTreeMap::new(),
        predecessor_manifest_hash: None,
        format_override: None,
        store: None,
        trust_floor: None,
        clock: &clock,
    };
    assert!(sign(&req).is_err(), "sign must be blocked >365d");

    let clock = FixedClock::new(late);
    let req = fx.verify_req(&out.signed_document, &fx.bundle_cose, &clock);
    let res = verify_digital(&req).unwrap();
    assert!(res.is_valid, "verify stays unlocked: {:?}", res.advisories);
    assert!(has_code(&res, "TRUST_BUNDLE_EXPIRED_FOR_SIGNING"));
}

#[test]
fn revocation_blocks_signing_and_is_non_retroactive_for_prior_signatures() {
    let fx = Fixture::new();
    let signed_at = fx.t0 + Duration::days(1);
    let out = fx.sign_at(signed_at, &fx.bundle_cose, None);

    // Revoked before signing -> sign() rejected (kid and mandate variants).
    for rev_bundle in [
        fx.bundle_with_revocation(Some(fx.t0), None),
        fx.bundle_with_revocation(None, Some(fx.t0)),
    ] {
        let clock = FixedClock::new(signed_at);
        let req = SignRequest {
            document_bytes: &fx.sample_pdf,
            author_private_key: fx.author_kp.secret_bytes(),
            mandate_cose: &fx.mandate_cose,
            trust_bundle_cose: &rev_bundle,
            trust_root_pubkey: &fx.root_pub,
            context_claims: BTreeMap::new(),
            critical_fields: BTreeMap::new(),
            predecessor_manifest_hash: None,
            format_override: None,
            store: None,
            trust_floor: None,
            clock: &clock,
        };
        assert!(sign(&req).is_err(), "revoked-before-sign must be rejected");
    }

    // Revoked after signing -> prior signature still valid, info advisory only.
    let post = fx.bundle_with_revocation(
        Some(signed_at + Duration::days(1)),
        Some(signed_at + Duration::days(1)),
    );
    let clock = FixedClock::new(signed_at + Duration::days(2));
    let req = fx.verify_req(&out.signed_document, &post, &clock);
    let res = verify_digital(&req).unwrap();
    assert!(res.is_valid, "{:?}", res.advisories);
    assert!(res.checks.mandate_compliance.passed);
    assert!(
        has_code(&res, "POST_SIGN_REVOCATION_NOTICE")
            || has_code(&res, "POST_SIGN_KEY_REVOCATION_NOTICE"),
        "{:?}",
        res.advisories
    );
}

#[test]
fn trust_floor_rejects_rollback_and_unverified_bundle_cannot_poison_floor() {
    let fx = Fixture::new();
    let signed_at = fx.t0 + Duration::days(1);
    let out = fx.sign_at(signed_at, &fx.bundle_cose, None);

    let floor_dir = tempfile::tempdir().unwrap();
    let floor = TrustFloorStore::open(floor_dir.path()).unwrap();
    let mut newer = fx.bundle.clone();
    newer.sequence = 2;
    newer.issued_at = fx.t0 + Duration::days(1);
    newer.version = "2026-10-15".into();
    floor.check_and_advance(&newer, signed_at).unwrap();

    // Downgraded bundle (sequence 1 < floor 2) rejected on verify.
    let clock = FixedClock::new(fx.t0 + Duration::days(2));
    let mut req = fx.verify_req(&out.signed_document, &fx.bundle_cose, &clock);
    req.trust_floor = Some(&floor);
    assert!(verify_digital(&req).is_err(), "rollback must be rejected");

    // Unverified bundle (wrong trust-root key) fails crypto first and cannot poison the floor.
    let floor2_dir = tempfile::tempdir().unwrap();
    let floor2 = TrustFloorStore::open(floor2_dir.path()).unwrap();
    let attacker = Keypair::generate();
    let clock = FixedClock::new(fx.t0 + Duration::days(2));
    let bad = VerifyRequest {
        input_bytes: &out.signed_document,
        trust_bundle_cose: &fx.bundle_cose,
        trust_root_pubkey: &attacker.public_bytes(),
        expected_context: BTreeMap::new(),
        local_org_id: None,
        store: None,
        trust_floor: Some(&floor2),
        mandate_repo: None,
        clock: &clock,
    };
    assert!(verify_digital(&bad).is_err());
    assert!(
        !floor2.floor_path().exists(),
        "floor must not be created by unverified bundle"
    );

    // Subsequent correctly-verified bundle still advances/passes.
    let clock = FixedClock::new(fx.t0 + Duration::days(2));
    let mut req = fx.verify_req(&out.signed_document, &fx.bundle_cose, &clock);
    req.trust_floor = Some(&floor2);
    let res = verify_digital(&req).unwrap();
    assert!(res.is_valid);
    assert!(floor2.floor_path().exists());
}

struct InMemoryBackend {
    records: RwLock<BTreeMap<[u8; 32], Vec<u8>>>,
    last_sync: RwLock<Option<DateTime<Utc>>>,
}

impl GenerationStoreBackend for InMemoryBackend {
    fn put_record(&self, envelope_sha256: &[u8; 32], record_cbor: &[u8]) -> acap_core::Result<()> {
        self.records
            .write()
            .unwrap()
            .insert(*envelope_sha256, record_cbor.to_vec());
        Ok(())
    }
    fn get_record(&self, envelope_sha256: &[u8; 32]) -> acap_core::Result<Option<Vec<u8>>> {
        Ok(self.records.read().unwrap().get(envelope_sha256).cloned())
    }
    fn last_sync_at(&self) -> acap_core::Result<Option<DateTime<Utc>>> {
        Ok(*self.last_sync.read().unwrap())
    }
}

#[test]
fn custom_backend_and_mandate_repository_rotation() {
    let fx = Fixture::new();
    let backend = InMemoryBackend {
        records: RwLock::new(BTreeMap::new()),
        last_sync: RwLock::new(Some(fx.t0 + Duration::days(5))),
    };
    let out = fx.sign_at(fx.t0 + Duration::days(1), &fx.bundle_cose, Some(&backend));
    assert_eq!(
        backend.get_record(&out.envelope_sha256).unwrap().unwrap(),
        out.generation_record_cbor
    );

    let art = export_print_code(&out.signed_document, PrintChannel::Auto).unwrap();
    let at = fx.t0 + Duration::days(2);

    // Custom backend resolves the printed QR internally.
    let clock = FixedClock::new(at);
    let mut req = fx.verify_req(&art.png_bytes, &fx.bundle_cose, &clock);
    req.store = Some(&backend);
    req.local_org_id = Some(&fx.org_id);
    let res = verify_printed_image(&req).unwrap();
    assert!(res.is_valid, "{:?}", res.advisories);
    assert!(res.source.index_resolved);

    // Tampered custom-backend record is detected.
    backend
        .put_record(&out.envelope_sha256, b"forged-record")
        .unwrap();
    let clock = FixedClock::new(at);
    let mut req = fx.verify_req(&art.png_bytes, &fx.bundle_cose, &clock);
    req.store = Some(&backend);
    req.local_org_id = Some(&fx.org_id);
    let res = verify_printed_image(&req).unwrap();
    assert!(!res.is_valid && has_code(&res, "STORE_RECORD_TAMPERED"));

    // Rotated mandate resolved through MandateRepository (no store).
    let mut repo = MandateRepository::new();
    repo.add_mandate_cose(fx.mandate_cose.clone()).unwrap();
    let clock = FixedClock::new(at);
    let mut req = fx.verify_req(&art.png_bytes, &fx.bundle_cose, &clock);
    req.mandate_repo = Some(&repo);
    let res = verify_printed_image(&req).unwrap();
    assert!(res.is_valid, "{:?}", res.advisories);
    assert_eq!(
        res.envelope.unwrap().mandate.unwrap().mandate_id,
        fx.mandate.mandate_id
    );
}
