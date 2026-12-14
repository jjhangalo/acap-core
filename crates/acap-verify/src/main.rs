//! Standalone, strictly read-only ACAP verifier CLI.
//!
//! Exit codes: `0` valid / well-formed, `1` verification failure
//! (invalid, indeterminate, rollback, or cryptographic error),
//! `2` CLI argument, file I/O, or malformed key/context input.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use acap_core::compliance::{inspect, verify, verify_digital, verify_printed_image};
use acap_core::crypto::{from_cbor, inspect_mandate_unverified, inspect_trust_bundle_unverified};
use acap_core::{
    format_short_code, verify_trust_bundle, FsGenerationStore, GenerationRecord,
    GenerationStoreBackend, MandateRepository, SystemClock, TrustFloorStore, VerificationResult,
    VerificationStatus, VerifyRequest,
};
use clap::{Parser, Subcommand, ValueEnum};

#[derive(Parser)]
#[command(
    name = "acap-verify",
    version,
    about = "Read-only ACAP verifier (offline; no signing keys accepted)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Verify a signed PDF or a printed QR image (PNG/JPEG).
    Verify(VerifyArgs),
    /// Unverified diagnostic extraction of an envelope, trust bundle,
    /// mandate, generation record, or QR image.
    Inspect(InspectArgs),
    /// Print the deterministic `ACAP-XXXX-XXXX` short code for a
    /// SHA-256 hex digest or a signed PDF.
    ShortCode(ShortCodeArgs),
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Mode {
    Auto,
    Digital,
    Print,
}

#[derive(clap::Args)]
struct VerifyArgs {
    /// Input signed PDF or QR image path.
    input: PathBuf,
    /// Trust bundle (`.acap-tb`) COSE_Sign1 bytes.
    #[arg(long)]
    trust_bundle: PathBuf,
    /// Trust-root Ed25519 public key: raw 32-byte file, hex file,
    /// or inline 64-character hex string.
    #[arg(long)]
    trust_root_key: String,
    /// Optional generation-record store directory.
    #[arg(long)]
    store_dir: Option<PathBuf>,
    /// Optional trust-floor directory or `trust_floor.json` path.
    /// Defaults to the store directory's floor when `--store-dir` is set.
    #[arg(long)]
    trust_floor: Option<PathBuf>,
    /// Optional directory of imported `.acap-mnd` mandate files.
    #[arg(long)]
    mandates_dir: Option<PathBuf>,
    /// Optional local organization ID for internal/external QR classification.
    #[arg(long)]
    local_org_id: Option<String>,
    /// Expected context as a JSON object, or `@path` to a JSON file.
    #[arg(long)]
    expected_context: Option<String>,
    /// Verification mode.
    #[arg(long, value_enum, default_value_t = Mode::Auto)]
    mode: Mode,
    /// Emit the full `VerificationResult` as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(clap::Args)]
struct InspectArgs {
    /// Input artifact path (signed PDF, QR image, `.acap-tb`, `.acap-mnd`, `.cbor`).
    input: PathBuf,
    /// Emit JSON only (no banner).
    #[arg(long)]
    json: bool,
}

#[derive(clap::Args)]
struct ShortCodeArgs {
    /// 64-character hex SHA-256 digest or a signed PDF path.
    arg: String,
}

fn read_file(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))
}

fn parse_trust_root_key(arg: &str) -> Result<[u8; 32], String> {
    fn decode_hex(s: &str) -> Result<[u8; 32], String> {
        let bytes =
            hex::decode(s.trim()).map_err(|e| format!("malformed trust-root key hex: {e}"))?;
        bytes
            .try_into()
            .map_err(|_| "trust-root key must be exactly 32 bytes".to_string())
    }
    if arg.len() == 64 {
        if let Ok(key) = decode_hex(arg) {
            return Ok(key);
        }
    }
    let raw = read_file(Path::new(arg))?;
    if raw.len() == 32 {
        return Ok(raw.try_into().expect("32 bytes checked"));
    }
    let text = String::from_utf8(raw)
        .map_err(|_| "trust-root key file is neither 32 raw bytes nor hex text".to_string())?;
    decode_hex(text.trim())
}

fn parse_expected_context(
    arg: Option<&str>,
) -> Result<BTreeMap<String, serde_json::Value>, String> {
    let Some(raw_arg) = arg else {
        return Ok(BTreeMap::new());
    };
    let text = if let Some(path) = raw_arg.strip_prefix('@') {
        String::from_utf8(read_file(Path::new(path))?)
            .map_err(|e| format!("expected-context file is not UTF-8: {e}"))?
    } else {
        raw_arg.to_string()
    };
    let value: serde_json::Value = serde_json::from_str(&text)
        .map_err(|e| format!("malformed --expected-context JSON: {e}"))?;
    let serde_json::Value::Object(map) = value else {
        return Err("--expected-context must be a JSON object".to_string());
    };
    Ok(map.into_iter().collect())
}

fn floor_dir(path: &Path) -> PathBuf {
    if path.extension().is_some_and(|ext| ext == "json") {
        path.parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    } else {
        path.to_path_buf()
    }
}

fn print_text_summary(result: &VerificationResult, org_tax_id: Option<&str>) {
    println!("status: {:?} (valid={})", result.status, result.is_valid);
    println!(
        "source: {} / {} (decode_confidence={}, index_resolved={})",
        result.source.origin,
        result.source.channel,
        result.source.decode_confidence,
        result.source.index_resolved
    );
    if let Some(envelope) = &result.envelope {
        if let Some(short_code) = &envelope.short_code {
            println!("short_code: {short_code}");
        }
        if let Some(hash) = &envelope.envelope_sha256 {
            println!("envelope_sha256: {}", hex::encode(hash));
        }
        if let Some(proj) = &envelope.print_projection {
            match org_tax_id.filter(|t| !t.trim().is_empty()) {
                Some(tax_id) => {
                    println!("org: {} ({}, tax_id={tax_id})", proj.org_name, proj.org_id);
                }
                None => println!("org: {} ({})", proj.org_name, proj.org_id),
            }
            println!("author: {} [{}]", proj.author_id, proj.author_role);
            println!("mandate: {}", proj.mandate_id);
        }
    }
    println!(
        "trust_bundle: {} (seq={}, age={}d, tier={:?}, stale={})",
        result.trust_data.version,
        result.trust_data.sequence,
        result.trust_data.age_days,
        result.trust_data.staleness_tier,
        result.trust_data.stale
    );
    println!(
        "checks: integrity={} author_signature={} corporate_authority={} mandate_compliance={} format={}",
        result.checks.integrity.passed,
        result.checks.author_signature.passed,
        result.checks.corporate_authority.passed,
        result.checks.mandate_compliance.passed,
        result.checks.format_consistency.passed
    );
    for advisory in &result.advisories {
        println!(
            "advisory [{}] {:?}: {}",
            advisory.code, advisory.severity, advisory.message
        );
    }
    match result.status {
        VerificationStatus::Valid => println!("verdict: VALID"),
        VerificationStatus::Indeterminate => println!("verdict: INDETERMINATE"),
        VerificationStatus::Invalid => println!("verdict: INVALID"),
    }
}

fn run_verify(args: VerifyArgs) -> ExitCode {
    let input = match read_file(&args.input) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let trust_bundle = match read_file(&args.trust_bundle) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let trust_root_pubkey = match parse_trust_root_key(&args.trust_root_key) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let expected_context = match parse_expected_context(args.expected_context.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let store = match &args.store_dir {
        Some(dir) => match FsGenerationStore::open(dir) {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("error: cannot open store {}: {e}", dir.display());
                return ExitCode::from(2);
            }
        },
        None => None,
    };
    let trust_floor: Option<TrustFloorStore> = match &args.trust_floor {
        Some(path) => Some(TrustFloorStore::new(floor_dir(path))),
        None => store.as_ref().map(FsGenerationStore::trust_floor_store),
    };
    let mandate_repo = match &args.mandates_dir {
        Some(dir) => match MandateRepository::load_from_dir(dir) {
            Ok(r) => Some(r),
            Err(e) => {
                eprintln!("error: cannot load mandates {}: {e}", dir.display());
                return ExitCode::from(2);
            }
        },
        None => None,
    };
    let clock = SystemClock;
    let store_backend: Option<&dyn GenerationStoreBackend> =
        store.as_ref().map(|s| s as &dyn GenerationStoreBackend);
    let req = VerifyRequest {
        input_bytes: &input,
        trust_bundle_cose: &trust_bundle,
        trust_root_pubkey: &trust_root_pubkey,
        expected_context,
        local_org_id: args.local_org_id.as_deref(),
        store: store_backend,
        trust_floor: trust_floor.as_ref(),
        mandate_repo: mandate_repo.as_ref(),
        clock: &clock,
    };
    let result = match args.mode {
        Mode::Auto => verify(&req),
        Mode::Digital => verify_digital(&req),
        Mode::Print => verify_printed_image(&req),
    };
    match result {
        Err(e) => {
            eprintln!("verification error: {e}");
            ExitCode::from(1)
        }
        Ok(result) => {
            if args.json {
                match serde_json::to_string_pretty(&result) {
                    Ok(json) => println!("{json}"),
                    Err(e) => {
                        eprintln!("error: cannot serialize result: {e}");
                        return ExitCode::from(2);
                    }
                }
            } else {
                let org_tax_id = result
                    .envelope
                    .as_ref()
                    .and_then(|e| e.print_projection.as_ref())
                    .map(|p| p.org_id.as_str())
                    .and_then(|org_id| {
                        verify_trust_bundle(&trust_bundle, &trust_root_pubkey)
                            .ok()
                            .and_then(|(tb, _)| tb.find_org(org_id).map(|o| o.tax_id.clone()))
                    });
                print_text_summary(&result, org_tax_id.as_deref());
            }
            if result.is_valid {
                ExitCode::from(0)
            } else {
                ExitCode::from(1)
            }
        }
    }
}

fn run_inspect(args: InspectArgs) -> ExitCode {
    let bytes = match read_file(&args.input) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let ext = args
        .input
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let value: Result<serde_json::Value, String> = match ext.as_str() {
        "acap-tb" => inspect_trust_bundle_unverified(&bytes)
            .map(|v| serde_json::to_value(v).expect("serializable"))
            .map_err(|e| e.to_string()),
        "acap-mnd" => inspect_mandate_unverified(&bytes)
            .map(|v| serde_json::to_value(v).expect("serializable"))
            .map_err(|e| e.to_string()),
        "cbor" => from_cbor::<GenerationRecord>(&bytes)
            .map(|v| serde_json::to_value(v).expect("serializable"))
            .map_err(|e| e.to_string()),
        _ => match inspect(&bytes) {
            Ok(Some(envelope)) => Ok(serde_json::to_value(envelope).expect("serializable")),
            Ok(None) => Err("no ACAP envelope found in input".to_string()),
            Err(e) => Err(e.to_string()),
        },
    };
    match value {
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
        Ok(value) => {
            if !args.json {
                println!("UNVERIFIED DIAGNOSTIC — parsed without trust verification; do not rely on these fields:");
            }
            match serde_json::to_string_pretty(&value) {
                Ok(json) => println!("{json}"),
                Err(e) => {
                    eprintln!("error: cannot serialize: {e}");
                    return ExitCode::from(2);
                }
            }
            ExitCode::from(0)
        }
    }
}

fn run_short_code(args: ShortCodeArgs) -> ExitCode {
    let arg = args.arg;
    if arg.len() == 64 {
        match hex::decode(&arg) {
            Ok(bytes) if bytes.len() == 32 => {
                let hash: [u8; 32] = bytes.try_into().expect("32 bytes checked");
                println!("{}", format_short_code(&hash));
                return ExitCode::from(0);
            }
            _ => {
                eprintln!("error: malformed 64-character hex SHA-256");
                return ExitCode::from(2);
            }
        }
    }
    let bytes = match read_file(Path::new(&arg)) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    match inspect(&bytes) {
        Ok(Some(envelope)) => match envelope.envelope_sha256 {
            Some(hash) => {
                println!("{}", format_short_code(&hash));
                ExitCode::from(0)
            }
            None => {
                eprintln!("error: envelope has no SHA-256");
                ExitCode::from(1)
            }
        },
        Ok(None) => {
            eprintln!("error: no ACAP envelope found in input");
            ExitCode::from(1)
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Verify(args) => run_verify(args),
        Commands::Inspect(args) => run_inspect(args),
        Commands::ShortCode(args) => run_short_code(args),
    }
}
