//! Deterministic golden test vectors (`test-vectors/v1/`).
//!
//! Regenerates every artifact from fixed TEST VECTOR KEY seeds and asserts
//! byte-for-byte stability against the committed files. Set
//! `ACAP_WRITE_TEST_VECTORS=1` to (re)write the golden files.

use std::collections::BTreeMap;
use std::path::PathBuf;

use acap_core::compliance::{
    export_print_code, sign, stamp_pdf_for_print, verify_digital, SignRequest, VerifyRequest,
};
use acap_core::{
    sign_mandate, sign_trust_bundle, FixedClock, Keypair, MandatePayload, OrganizationRecord,
    PrintChannel, TrustBundlePayload,
};
use chrono::{Duration, TimeZone, Utc};

const KID: &str = "org_vector:usr_1:2026-10";

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/v1")
}

fn generate() -> Vec<(String, Vec<u8>)> {
    // Fixed TEST VECTOR KEY seeds — public test material only, never production keys.
    let root_kp = Keypair::from_secret_bytes(&[1u8; 32]).unwrap();
    let org_kp = Keypair::from_secret_bytes(&[2u8; 32]).unwrap();
    let author_kp = Keypair::from_secret_bytes(&[3u8; 32]).unwrap();
    let t0 = Utc.with_ymd_and_hms(2026, 10, 14, 12, 0, 0).unwrap();

    let mut keys = BTreeMap::new();
    keys.insert(KID.to_string(), author_kp.public_hex());
    let bundle = TrustBundlePayload {
        version: "2026-10-14".into(),
        sequence: 1,
        issued_at: t0,
        organizations: vec![OrganizationRecord {
            org_id: "org_vector".into(),
            org_name: "Vector Issuer Lda".into(),
            tax_id: "5412093".into(),
            org_root_pubkey: org_kp.public_hex(),
            pre_registered_author_keys: keys,
        }],
        revoked_kids: BTreeMap::new(),
        revoked_mandate_ids: BTreeMap::new(),
    };
    let bundle_cose = sign_trust_bundle(&bundle, root_kp.secret_bytes(), "test-root").unwrap();
    let mandate = MandatePayload {
        mandate_id: "mnd_vector_1".into(),
        org_id: "org_vector".into(),
        author_id: "usr_1".into(),
        author_public_key_kid: KID.into(),
        role: "Director".into(),
        issued_at: t0,
        expires_at: t0 + Duration::days(365),
        scope: "internal_audit".into(),
    };
    let mandate_cose = sign_mandate(&mandate, org_kp.secret_bytes()).unwrap();

    let pdf = acap_core::pdf::create_sample_pdf(
        "Test Vector Contract",
        &["Referencia: VECTOR-001", "Valor: 1000.00 AOA"],
    )
    .unwrap();
    let root_pub = root_kp.public_bytes();
    let clock = FixedClock::new(t0 + Duration::days(1));
    let mut ctx = BTreeMap::new();
    ctx.insert(
        "environmental_snapshot".into(),
        serde_json::json!({"capture_device_uuid": "dev_vector_01"}),
    );
    let mut crit = BTreeMap::new();
    crit.insert("referencia".into(), serde_json::json!("VECTOR-001"));
    let out = sign(&SignRequest {
        document_bytes: &pdf,
        author_private_key: author_kp.secret_bytes(),
        mandate_cose: &mandate_cose,
        trust_bundle_cose: &bundle_cose,
        trust_root_pubkey: &root_pub,
        context_claims: ctx,
        critical_fields: crit,
        predecessor_manifest_hash: None,
        format_override: None,
        store: None,
        trust_floor: None,
        clock: &clock,
    })
    .unwrap();

    let art = export_print_code(&out.signed_document, PrintChannel::Auto).unwrap();
    let (print_pdf, _) = stamp_pdf_for_print(&out.signed_document).unwrap();

    let v_clock = FixedClock::new(t0 + Duration::days(2));
    let result = verify_digital(&VerifyRequest {
        input_bytes: &out.signed_document,
        trust_bundle_cose: &bundle_cose,
        trust_root_pubkey: &root_pub,
        expected_context: BTreeMap::new(),
        local_org_id: Some("org_vector"),
        store: None,
        trust_floor: None,
        mandate_repo: None,
        clock: &v_clock,
    })
    .unwrap();
    assert!(
        result.is_valid,
        "vector verification must pass: {:?}",
        result.advisories
    );

    let expected = serde_json::json!({
        "description": "Deterministic ACAP v1 test vectors. Keys are fixed TEST VECTOR KEY seeds (32 bytes of 0x01/0x02/0x03); never use in production.",
        "trust_root_pubkey_hex": hex::encode(root_pub),
        "org_root_pubkey_hex": org_kp.public_hex(),
        "author_pubkey_hex": author_kp.public_hex(),
        "envelope_sha256": hex::encode(out.envelope_sha256),
        "short_code": out.short_code,
        "signed_at": "2026-10-15T12:00:00Z",
        "verification": result,
    });
    let expected_bytes = serde_json::to_vec_pretty(&expected).unwrap();

    vec![
        ("trust.acap-tb".into(), bundle_cose),
        ("mandate.acap-mnd".into(), mandate_cose),
        ("document.signed.pdf".into(), out.signed_document),
        ("document.print.pdf".into(), print_pdf),
        ("qr.png".into(), art.png_bytes),
        ("record.cbor".into(), out.generation_record_cbor),
        ("expected.json".into(), {
            let mut b = expected_bytes;
            b.push(b'\n');
            b
        }),
    ]
}

#[test]
fn golden_vectors_are_byte_stable() {
    let dir = vectors_dir();
    let artifacts = generate();
    if std::env::var_os("ACAP_WRITE_TEST_VECTORS").is_some() {
        std::fs::create_dir_all(&dir).unwrap();
        for (name, bytes) in &artifacts {
            std::fs::write(dir.join(name), bytes).unwrap();
        }
        return;
    }
    for (name, bytes) in &artifacts {
        let on_disk = std::fs::read(dir.join(name)).unwrap_or_else(|e| {
            panic!("missing golden vector {name} ({e}); run with ACAP_WRITE_TEST_VECTORS=1")
        });
        assert_eq!(
            &on_disk, bytes,
            "golden vector {name} changed; regenerate deliberately"
        );
    }
}
