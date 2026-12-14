//! End-to-end tests for the read-only `acap-verify` binary using
//! `std::process::Command` against `CARGO_BIN_EXE_acap-verify`.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use acap_core::compliance::{export_print_code, sign, SignRequest};
use acap_core::{
    sign_mandate, sign_trust_bundle, ClockProvider, FsGenerationStore, Keypair, MandatePayload,
    OrganizationRecord, PrintChannel, SystemClock, TrustBundlePayload,
};
use chrono::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_acap-verify");
const KID: &str = "org_cli:usr_1:2026";

struct Fixture {
    dir: tempfile::TempDir,
    root_pub_hex: String,
    bundle_path: std::path::PathBuf,
    signed_path: std::path::PathBuf,
    qr_path: std::path::PathBuf,
    short_code: String,
    envelope_hex: String,
}

fn build_fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let root_kp = Keypair::generate();
    let org_kp = Keypair::generate();
    let author_kp = Keypair::generate();
    let now = SystemClock.now();
    let mut keys = BTreeMap::new();
    keys.insert(KID.to_string(), author_kp.public_hex());
    let bundle = TrustBundlePayload {
        version: "cli-test".into(),
        sequence: 1,
        issued_at: now,
        organizations: vec![OrganizationRecord {
            org_id: "org_cli".into(),
            org_name: "CLI Test Issuer".into(),
            tax_id: "5412093".into(),
            org_root_pubkey: org_kp.public_hex(),
            pre_registered_author_keys: keys,
        }],
        revoked_kids: BTreeMap::new(),
        revoked_mandate_ids: BTreeMap::new(),
    };
    let bundle_cose = sign_trust_bundle(&bundle, root_kp.secret_bytes(), "test-root").unwrap();
    let mandate = MandatePayload {
        mandate_id: "mnd_cli_1".into(),
        org_id: "org_cli".into(),
        author_id: "usr_1".into(),
        author_public_key_kid: KID.into(),
        role: "Director".into(),
        issued_at: now,
        expires_at: now + Duration::days(3650),
        scope: "internal_audit".into(),
    };
    let mandate_cose = sign_mandate(&mandate, org_kp.secret_bytes()).unwrap();

    let store = FsGenerationStore::open(dir.path().join("store")).unwrap();
    let pdf = acap_core::pdf::create_sample_pdf("CLI Contract", &["Ref: CLI-1"]).unwrap();
    let mut ctx = BTreeMap::new();
    ctx.insert(
        "environmental_snapshot".into(),
        serde_json::json!({"capture_device_uuid": "dev_cli_01"}),
    );
    let clock = SystemClock;
    let root_pub = root_kp.public_bytes();
    let out = sign(&SignRequest {
        document_bytes: &pdf,
        author_private_key: author_kp.secret_bytes(),
        mandate_cose: &mandate_cose,
        trust_bundle_cose: &bundle_cose,
        trust_root_pubkey: &root_pub,
        context_claims: ctx,
        critical_fields: BTreeMap::new(),
        predecessor_manifest_hash: None,
        format_override: None,
        store: Some(&store),
        trust_floor: None,
        clock: &clock,
    })
    .unwrap();

    let art = export_print_code(&out.signed_document, PrintChannel::Auto).unwrap();
    let bundle_path = dir.path().join("trust.acap-tb");
    let signed_path = dir.path().join("doc.signed.pdf");
    let qr_path = dir.path().join("qr.png");
    std::fs::write(&bundle_path, &bundle_cose).unwrap();
    std::fs::write(&signed_path, &out.signed_document).unwrap();
    std::fs::write(&qr_path, &art.png_bytes).unwrap();
    std::fs::write(dir.path().join("mnd_cli_1.acap-mnd"), &mandate_cose).unwrap();

    Fixture {
        envelope_hex: hex::encode(out.envelope_sha256),
        short_code: out.short_code,
        dir,
        root_pub_hex: hex::encode(root_pub),
        bundle_path,
        signed_path,
        qr_path,
    }
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(BIN)
        .args(args)
        .output()
        .expect("acap-verify binary should run")
}

fn verify_args<'a>(fx: &'a Fixture, input: &'a Path) -> Vec<&'a str> {
    vec![
        "verify",
        input.to_str().unwrap(),
        "--trust-bundle",
        fx.bundle_path.to_str().unwrap(),
        "--trust-root-key",
        &fx.root_pub_hex,
    ]
}

#[test]
fn verify_valid_digital_text_json_printed_and_tamper() {
    let fx = build_fixture();

    let out = run(&verify_args(&fx, &fx.signed_path));
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("VALID"), "{text}");
    assert!(text.contains("tax_id=5412093"), "{text}");
    assert!(text.contains("trust_bundle:"), "{text}");

    let mut args = verify_args(&fx, &fx.signed_path);
    args.push("--json");
    let out = run(&args);
    assert_eq!(out.status.code(), Some(0));
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(value["is_valid"], serde_json::json!(true));
    assert_eq!(value["status"], serde_json::json!("VALID"));

    // Printed QR image auto-detects.
    let out = run(&verify_args(&fx, &fx.qr_path));
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );

    // Tampered PDF -> exit 1.
    let mut tampered = std::fs::read(&fx.signed_path).unwrap();
    tampered[120] ^= 0x01;
    let tampered_path = fx.dir.path().join("tampered.pdf");
    std::fs::write(&tampered_path, &tampered).unwrap();
    let out = run(&verify_args(&fx, &tampered_path));
    assert_eq!(out.status.code(), Some(1));

    // Wrong trust root -> exit 1 (unverified bundle rejected).
    let other = Keypair::generate();
    let other_hex = hex::encode(other.public_bytes());
    let args = vec![
        "verify",
        fx.signed_path.to_str().unwrap(),
        "--trust-bundle",
        fx.bundle_path.to_str().unwrap(),
        "--trust-root-key",
        &other_hex,
    ];
    assert_eq!(run(&args).status.code(), Some(1));

    // Expected context via @file.
    let ctx_path = fx.dir.path().join("ctx.json");
    std::fs::write(&ctx_path, r#"{"capture_device_uuid":"dev_cli_01"}"#).unwrap();
    let mut args = verify_args(&fx, &fx.signed_path);
    args.push("--expected-context");
    let ctx_arg = format!("@{}", ctx_path.display());
    args.push(&ctx_arg);
    assert_eq!(run(&args).status.code(), Some(0));
}

#[test]
fn verify_store_mandates_and_key_file_forms() {
    let fx = build_fixture();
    let key_path = fx.dir.path().join("root.pub");
    std::fs::write(&key_path, &fx.root_pub_hex).unwrap();

    let store_dir = fx.dir.path().join("store");
    let mandates_dir = fx.dir.path().join("mandates");
    std::fs::create_dir_all(&mandates_dir).unwrap();
    std::fs::write(
        mandates_dir.join("mnd_cli_1.acap-mnd"),
        std::fs::read(fx.dir.path().join("mnd_cli_1.acap-mnd")).unwrap(),
    )
    .unwrap();

    let args = vec![
        "verify",
        fx.qr_path.to_str().unwrap(),
        "--trust-bundle",
        fx.bundle_path.to_str().unwrap(),
        "--trust-root-key",
        key_path.to_str().unwrap(),
        "--store-dir",
        store_dir.to_str().unwrap(),
        "--mandates-dir",
        mandates_dir.to_str().unwrap(),
        "--local-org-id",
        "org_cli",
        "--mode",
        "print",
    ];
    let out = run(&args);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn inspect_banner_json_and_bundle() {
    let fx = build_fixture();
    let out = run(&["inspect", fx.signed_path.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("UNVERIFIED DIAGNOSTIC"), "{text}");

    let out = run(&["inspect", fx.signed_path.to_str().unwrap(), "--json"]);
    assert_eq!(out.status.code(), Some(0));
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(value["short_code"], serde_json::json!(fx.short_code));

    let out = run(&["inspect", fx.bundle_path.to_str().unwrap(), "--json"]);
    assert_eq!(out.status.code(), Some(0));
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(value["sequence"], serde_json::json!(1));
}

#[test]
fn short_code_from_hex_and_pdf_and_exit2_errors() {
    let fx = build_fixture();
    let out = run(&["short-code", &fx.envelope_hex]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), fx.short_code);

    let out = run(&["short-code", fx.signed_path.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), fx.short_code);

    // Unreadable input -> exit 2.
    let missing = fx.dir.path().join("nope.pdf");
    let out = run(&["inspect", missing.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));

    // Malformed trust-root key -> exit 2.
    let args = vec![
        "verify",
        fx.signed_path.to_str().unwrap(),
        "--trust-bundle",
        fx.bundle_path.to_str().unwrap(),
        "--trust-root-key",
        "not-a-key",
    ];
    assert_eq!(run(&args).status.code(), Some(2));

    // No signing subcommand exists (strictly read-only surface).
    let out = run(&["sign", "whatever"]);
    assert_eq!(out.status.code(), Some(2));
}
