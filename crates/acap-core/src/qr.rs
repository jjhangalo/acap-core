//! EU-DCC-inspired offline optical QR pipeline (`AC1:` + Base45 + zlib + QR Level H),
//! Crockford Base32 manual short-code formatting, v1.6 visual customization with center
//! company logo, 2-stage Pre-Flight Optical Readability Guard, and multi-QR scanning.

use std::io::{Read, Write};

use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use image::codecs::png::{CompressionType, FilterType as PngFilterType, PngEncoder};
use image::imageops::{crop_imm, resize, FilterType};
use image::{DynamicImage, ExtendedColorType, GrayImage, ImageEncoder, Luma, Rgb, RgbImage};
use qrcode::{Color, EcLevel, QrCode, Version};
use rqrr::PreparedImage;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{AcapError, Result};

/// Protocol prefix prepended to Base45-encoded zlib-compressed `PrintProjection` COSE payloads.
/// Uses strictly QR Alphanumeric mode characters for maximum symbol density.
pub const QR_PREFIX: &str = "AC1:";

/// Strict upper bound on decompressed QR payload size (8 KiB) to neutralize decompression bombs.
pub const MAX_DECOMPRESSED_QR_BYTES: usize = 8192;

/// Strict upper bound on central logo reserve area relative to QR matrix area (`16%`, v1.6 §5.2).
/// Preserves at least half of ISO/IEC 18004 Level-H (~30%) Reed-Solomon error-correction budget.
pub const MAX_LOGO_AREA_RATIO: f64 = 0.16;

/// Recommended default center logo area ratio (`14%`, v1.6 §5.2).
pub const RECOMMENDED_LOGO_AREA_RATIO: f64 = 0.14;

/// Strict minimum physical linear dimension per QR module on paper (`0.28 mm`, v1.6 §5.3).
pub const MIN_MODULE_SIZE_MM: f64 = 0.28;

/// Recommended physical linear dimension per QR module on paper (`0.30 mm`, v1.6 §5.3).
pub const RECOMMENDED_MODULE_SIZE_MM: f64 = 0.30;

/// Strict upper bound on normalized company logo PNG storage size (`32 KiB`, v1.6 §8.2).
pub const MAX_COMPANY_LOGO_PNG_BYTES: usize = 32_768;

/// Crockford Base32 alphabet (omits visually ambiguous `I`, `L`, `O`, `U`).
const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Pixels per QR module when rendering standalone PNG artifacts (>= 6 px/module).
const QR_MODULE_SCALE_PX: u32 = 6;

/// Quiet zone border width in QR modules (>= 4 modules per ISO/IEC 18004).
const QR_QUIET_ZONE_MODULES: u32 = 4;

/// Minimum clearance in modules from every QR matrix edge to guarantee the center logo reserve
/// never intersects the 3 finder patterns (`0..7`), separators (`7`), or format info (`8`).
const MIN_LOGO_EDGE_CLEARANCE_MODULES: u32 = 9;

/// Visual caption layout mode for stamped ACAP QR codes (v1.6 §5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QrCaptionMode {
    /// v1.6 default: crisp square QR over opaque white with discrete centered `ACAP-XXXX-XXXX` line below.
    #[default]
    CompactCode,
    /// Classic v1.5 horizontal card with QR on left and full organization/author/timestamp metadata on right.
    ExpandedBanner,
    /// Pure QR symbol with mandatory quiet zone and zero text lines.
    QrOnly,
}

fn default_logo_area_ratio() -> f64 {
    RECOMMENDED_LOGO_AREA_RATIO
}

/// Visual customization options for ACAP QR rendering and PDF stamping (v1.6 §5.1–§5.4).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QrVisualStyle {
    #[serde(default)]
    pub caption_mode: QrCaptionMode,
    #[serde(default)]
    pub use_company_logo: bool,
    #[serde(default = "default_logo_area_ratio")]
    pub logo_area_ratio: f64,
    #[serde(default)]
    pub border: bool,
}

impl Default for QrVisualStyle {
    fn default() -> Self {
        Self {
            caption_mode: QrCaptionMode::CompactCode,
            use_company_logo: false,
            logo_area_ratio: RECOMMENDED_LOGO_AREA_RATIO,
            border: false,
        }
    }
}

/// Diagnostic report produced by the 2-stage Pre-Flight Optical Readability Guard (v1.6 §5.3).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OpticalReadabilityReport {
    pub passed: bool,
    pub qr_version: i16,
    pub matrix_modules: u32,
    pub total_modules_with_quiet_zone: u32,
    pub module_size_mm: f64,
    pub min_module_size_mm: f64,
    pub recommended_size_mm: f64,
    pub logo_area_ratio: f64,
    pub simulated_300dpi_px: u32,
    pub decoded_roundtrip_ok: bool,
}

/// Generated physical-print QR code artifact ready for standalone export or PDF stamping.
#[derive(Debug, Clone)]
pub struct QrPrintArtifact {
    pub payload_string: String,
    pub short_code: String,
    pub qr_version: i16,
    pub png_bytes: Vec<u8>,
}

/// Encodes the first 5 bytes (40 bits) of `envelope_sha256` into an 8-character
/// Crockford Base32 manual lookup code formatted as `ACAP-XXXX-XXXX`.
pub fn format_short_code(envelope_sha256: &[u8; 32]) -> String {
    let mut acc: u64 = 0;
    for &byte in &envelope_sha256[..5] {
        acc = (acc << 8) | u64::from(byte);
    }

    let mut chars = [b'0'; 8];
    for (idx, slot) in chars.iter_mut().enumerate() {
        let shift = 35 - (idx * 5);
        let nibble = ((acc >> shift) & 0x1F) as usize;
        *slot = CROCKFORD_ALPHABET[nibble];
    }

    let first = std::str::from_utf8(&chars[..4]).expect("ASCII Crockford characters");
    let second = std::str::from_utf8(&chars[4..8]).expect("ASCII Crockford characters");
    format!("ACAP-{first}-{second}")
}

/// Encodes a signed `print_cose` blob into a high-redundancy (EC Level H) QR PNG image
/// along with its `AC1:` Base45 payload string and Crockford Base32 short manual code.
pub fn encode_print_qr(
    print_cose_bytes: &[u8],
    envelope_sha256: &[u8; 32],
) -> Result<QrPrintArtifact> {
    let (code, payload_string, qr_version) = build_level_h_qr(print_cose_bytes)?;
    let gray = render_qr_gray(&code);
    let png_bytes = encode_gray_png(&gray)?;
    let short_code = format_short_code(envelope_sha256);

    Ok(QrPrintArtifact {
        payload_string,
        short_code,
        qr_version,
        png_bytes,
    })
}

/// Encodes a signed `print_cose` blob with v1.6 visual customization (optional center company
/// logo bounded by [`MAX_LOGO_AREA_RATIO`]) and runs the mandatory 2-stage Pre-Flight Optical
/// Readability Guard:
///
/// 1. **Stage 1 (`MIN_MODULE_SIZE_MM = 0.28`):** rejects any physical `size_mm` where linear
///    module width `size_mm / (M + 8)` falls below `0.28 mm`.
/// 2. **Stage 2 (300 DPI simulation + `rqrr` round-trip):** resamples the final rendered QR
///    (including any center logo) to 300 DPI, applies mild 3x3 toner-gain/edge-spread filtering,
///    Otsu-rebinarizes, and verifies bit-for-bit `print_cose_bytes` round-trip decoding.
pub fn encode_print_qr_with_style(
    print_cose_bytes: &[u8],
    envelope_sha256: &[u8; 32],
    style: &QrVisualStyle,
    size_mm: f64,
    center_logo_png: Option<&[u8]>,
) -> Result<(QrPrintArtifact, OpticalReadabilityReport)> {
    let (code, payload_string, qr_version) = build_level_h_qr(print_cose_bytes)?;
    let matrix_modules = code.width() as u32;
    let total_modules = matrix_modules + 2 * QR_QUIET_ZONE_MODULES;
    let recommended_size_mm = (f64::from(total_modules) * RECOMMENDED_MODULE_SIZE_MM).ceil();

    // Validate center logo ratio before rendering/sizing if enabled (v1.6 §5.2).
    if style.use_company_logo {
        validate_logo_area_ratio(style.logo_area_ratio)?;
    }

    // Stage 1 Pre-Flight: enforce physical minimum module size (>= 0.28 mm/module).
    if !size_mm.is_finite() || size_mm <= 0.0 {
        return Err(AcapError::QrModuleTooSmall {
            actual_mm: 0.0,
            min_mm: MIN_MODULE_SIZE_MM,
            recommended_size_mm,
        });
    }
    let module_size_mm = size_mm / f64::from(total_modules);
    if module_size_mm + 1e-12 < MIN_MODULE_SIZE_MM {
        return Err(AcapError::QrModuleTooSmall {
            actual_mm: module_size_mm,
            min_mm: MIN_MODULE_SIZE_MM,
            recommended_size_mm,
        });
    }

    // Center logo rendering (RGB8 when a logo is composited, L8 otherwise).
    let (png_bytes, final_luma, actual_logo_ratio) = if style.use_company_logo {
        if let Some(logo_png) = center_logo_png {
            let (rgb_img, actual_ratio) =
                render_qr_rgb_with_logo(&code, style.logo_area_ratio, logo_png)?;
            let luma = DynamicImage::ImageRgb8(rgb_img.clone()).to_luma8();
            let png = encode_rgb_png(&rgb_img)?;
            (png, luma, actual_ratio)
        } else {
            let gray = render_qr_gray(&code);
            let png = encode_gray_png(&gray)?;
            (png, gray, 0.0)
        }
    } else {
        let gray = render_qr_gray(&code);
        let png = encode_gray_png(&gray)?;
        (png, gray, 0.0)
    };

    // Stage 2 Pre-Flight: 300 DPI laser print simulation + rqrr bit-for-bit round-trip decode.
    let sim_px = run_preflight_300dpi_roundtrip(&final_luma, size_mm, print_cose_bytes)?;

    let short_code = format_short_code(envelope_sha256);
    let artifact = QrPrintArtifact {
        payload_string,
        short_code,
        qr_version,
        png_bytes,
    };
    let report = OpticalReadabilityReport {
        passed: true,
        qr_version,
        matrix_modules,
        total_modules_with_quiet_zone: total_modules,
        module_size_mm,
        min_module_size_mm: MIN_MODULE_SIZE_MM,
        recommended_size_mm,
        logo_area_ratio: actual_logo_ratio,
        simulated_300dpi_px: sim_px,
        decoded_roundtrip_ok: true,
    };

    Ok((artifact, report))
}

/// Normalizes an uploaded company logo (PNG/JPEG) onto an opaque `#FFFFFF` background, scales
/// it smoothly within `<= 256x256` and `<= MAX_COMPANY_LOGO_PNG_BYTES` (`32 KiB`), runs the
/// 2-stage Pre-Flight Optical Readability Guard against a representative Version 15/16 Level-H
/// ACAP payload, and returns `(normalized_png_bytes, sha256_hex)`.
pub fn normalize_and_validate_company_logo(
    raw_image_bytes: &[u8],
    logo_area_ratio: f64,
) -> Result<(Vec<u8>, String)> {
    validate_logo_area_ratio(logo_area_ratio)?;

    let dyn_img = image::load_from_memory(raw_image_bytes).map_err(|e| {
        AcapError::Qr(format!(
            "Failed to decode company logo image (PNG/JPEG): {e}"
        ))
    })?;
    let rgb_full = composite_on_white(&dyn_img)?;
    let (orig_w, orig_h) = rgb_full.dimensions();
    let max_orig = orig_w.max(orig_h);

    // Try progressive max dimensions starting at min(orig, 256) so crisp logos remain high
    // quality while noisy/photographic uploads still normalize cleanly under 32 KiB.
    let candidate_dims: [u32; 6] = [max_orig.min(256), 192, 160, 128, 96, 64];
    let mut normalized_png: Option<Vec<u8>> = None;
    let mut last_size = 0usize;

    for target_max in candidate_dims {
        if target_max == 0 {
            continue;
        }
        let scaled = if max_orig > target_max {
            resize_rgb_fit(&rgb_full, target_max, target_max)
        } else {
            rgb_full.clone()
        };
        let encoded = encode_rgb_png(&scaled)?;
        last_size = encoded.len();
        if encoded.len() <= MAX_COMPANY_LOGO_PNG_BYTES {
            normalized_png = Some(encoded);
            break;
        }
    }

    let png_bytes = normalized_png.ok_or_else(|| {
        AcapError::Qr(format!(
            "Normalized company logo PNG ({last_size} bytes) exceeds maximum allowed {MAX_COMPANY_LOGO_PNG_BYTES} bytes"
        ))
    })?;

    // Run Pre-Flight Optical Readability Guard over a synthetic representative Version 15/16
    // Level-H payload at the recommended physical size for that version (>= 24.0 mm).
    let (sample_payload, sample_hash) = synthetic_representative_v15_payload();
    let (sample_code, _, _) = build_level_h_qr(&sample_payload)?;
    let sample_total_modules = sample_code.width() as u32 + 2 * QR_QUIET_ZONE_MODULES;
    let test_size_mm =
        24.0_f64.max((f64::from(sample_total_modules) * RECOMMENDED_MODULE_SIZE_MM).ceil());

    let style = QrVisualStyle {
        caption_mode: QrCaptionMode::CompactCode,
        use_company_logo: true,
        logo_area_ratio,
        border: false,
    };
    encode_print_qr_with_style(
        &sample_payload,
        &sample_hash,
        &style,
        test_size_mm,
        Some(&png_bytes),
    )?;

    let sha256_hex = hex::encode(Sha256::digest(&png_bytes));
    Ok((png_bytes, sha256_hex))
}

/// Decodes an `AC1:`-prefixed Base45+zlib QR payload string back into raw `print_cose` bytes,
/// enforcing a strict `MAX_DECOMPRESSED_QR_BYTES` (8192 B) decompression-bomb guard.
pub fn decode_qr_string(qr_text: &str) -> Result<Vec<u8>> {
    let trimmed = qr_text.trim();
    let Some(b45_body) = trimmed.strip_prefix(QR_PREFIX) else {
        return Err(AcapError::Qr(format!(
            "QR payload does not start with expected '{QR_PREFIX}' prefix"
        )));
    };

    if b45_body.is_empty() {
        return Err(AcapError::Qr("QR payload after prefix is empty".into()));
    }

    let compressed = base45::decode(b45_body)
        .map_err(|e| AcapError::Qr(format!("Invalid Base45 encoding in QR payload: {e}")))?;

    let decoder = ZlibDecoder::new(compressed.as_slice());
    let mut bounded = decoder.take((MAX_DECOMPRESSED_QR_BYTES + 1) as u64);
    let mut decompressed = Vec::new();
    bounded
        .read_to_end(&mut decompressed)
        .map_err(|e| AcapError::Qr(format!("Failed to zlib-decompress QR payload: {e}")))?;

    if decompressed.len() > MAX_DECOMPRESSED_QR_BYTES {
        return Err(AcapError::Qr(format!(
            "Decompressed QR payload exceeds safety limit of {MAX_DECOMPRESSED_QR_BYTES} bytes (possible decompression bomb)"
        )));
    }

    if decompressed.is_empty() {
        return Err(AcapError::Qr("Decompressed QR payload is empty".into()));
    }

    Ok(decompressed)
}

/// Decodes ALL QR codes visible in an image (PNG/JPEG), returning each decoded string along
/// with its normalized bounding box `[x_min, y_min, x_max, y_max]` in `0.0..=1.0` coordinates.
pub fn decode_all_qr_texts_from_image(image_bytes: &[u8]) -> Result<Vec<(String, [f64; 4])>> {
    let dyn_img = image::load_from_memory(image_bytes)
        .map_err(|e| AcapError::Qr(format!("Failed to decode input image (PNG/JPEG): {e}")))?;
    let luma = dyn_img.to_luma8();
    let (w, h) = luma.dimensions();
    if w == 0 || h == 0 {
        return Err(AcapError::Qr("Input image has zero dimensions".into()));
    }
    Ok(decode_all_qr_texts_from_luma(&luma))
}

/// Decodes an ACAP QR code from raw PNG or JPEG image bytes (such as a phone photo or scan),
/// applying adaptive contrast-stretching, downscaling, and multi-region crop fallbacks for
/// challenging real-world camera captures.
///
/// When multiple QR codes appear in the same image (e.g., a third-party QR code alongside
/// an ACAP QR), all detected grids are evaluated and non-`AC1:` codes are silently ignored.
///
/// Returns `(print_cose_bytes, raw_qr_text)`.
pub fn decode_print_qr_image(image_bytes: &[u8]) -> Result<(Vec<u8>, String)> {
    let dyn_img = image::load_from_memory(image_bytes)
        .map_err(|e| AcapError::Qr(format!("Failed to decode input image (PNG/JPEG): {e}")))?;
    let luma = dyn_img.to_luma8();
    let (w, h) = luma.dimensions();
    if w == 0 || h == 0 {
        return Err(AcapError::Qr("Input image has zero dimensions".into()));
    }

    let mut saw_non_acap_qr = false;

    // Pass 1: Direct full-resolution grayscale scan (adaptive + Otsu binarization).
    if let Some(res) = try_scan_all_modes(&luma, &mut saw_non_acap_qr) {
        return res;
    }

    // Pass 2: Contrast-stretched full-resolution scan (handles dim/washed-out paper photos).
    let stretched = contrast_stretch(&luma);
    if let Some(res) = try_scan_all_modes(&stretched, &mut saw_non_acap_qr) {
        return res;
    }

    // Pass 2.5: 2x upscale fallback for compact low-pixel-count images (< 700 px) where
    // rqrr's integer finder-pattern heuristic can miss fractional-pixel module boundaries.
    if w.max(h) < 700 {
        let upscaled = resize(&stretched, w * 2, h * 2, FilterType::Triangle);
        if let Some(res) = try_scan_all_modes(&upscaled, &mut saw_non_acap_qr) {
            return res;
        }
    }

    // Pass 3: Downscaled scans for high-resolution camera photos where sensor noise or
    // JPEG macroblocks disturb finder pattern ratios.
    let max_dim = w.max(h);
    for target_max in [1400u32, 960u32] {
        if max_dim > target_max {
            let scaled = resize_max_dim(&luma, target_max);
            if let Some(res) = try_scan_all_modes(&scaled, &mut saw_non_acap_qr) {
                return res;
            }
            let scaled_stretched = contrast_stretch(&scaled);
            if let Some(res) = try_scan_all_modes(&scaled_stretched, &mut saw_non_acap_qr) {
                return res;
            }
        }
    }

    // Pass 4: Region crop fallbacks covering all v1.6 placement zones (bottom-right,
    // top-center, top-left, top-right, bottom-left) for full-page photos.
    if w >= 400 && h >= 400 {
        let crop_regions = [
            // Bottom-right (65% x 65%)
            (
                (w * 35) / 100,
                (h * 35) / 100,
                w - (w * 35) / 100,
                h - (h * 35) / 100,
            ),
            // Top-center band (60% width centered x top 50%)
            ((w * 20) / 100, 0, (w * 60) / 100, (h * 50) / 100),
            // Top-left (60% x 50%)
            (0, 0, (w * 60) / 100, (h * 50) / 100),
            // Top-right (60% x 50%)
            ((w * 40) / 100, 0, w - (w * 40) / 100, (h * 50) / 100),
            // Bottom-left (60% x 50%)
            (0, (h * 50) / 100, (w * 60) / 100, h - (h * 50) / 100),
        ];

        for (crop_x, crop_y, crop_w, crop_h) in crop_regions {
            if crop_w == 0 || crop_h == 0 {
                continue;
            }
            let quad = crop_imm(&luma, crop_x, crop_y, crop_w, crop_h).to_image();
            if let Some(res) = try_scan_all_modes(&quad, &mut saw_non_acap_qr) {
                return res;
            }
            let quad_stretched = contrast_stretch(&quad);
            if let Some(res) = try_scan_all_modes(&quad_stretched, &mut saw_non_acap_qr) {
                return res;
            }
            if crop_w.max(crop_h) < 700 {
                let upscaled = resize(
                    &quad_stretched,
                    crop_w * 2,
                    crop_h * 2,
                    FilterType::Triangle,
                );
                if let Some(res) = try_scan_all_modes(&upscaled, &mut saw_non_acap_qr) {
                    return res;
                }
            }
        }
    }

    if saw_non_acap_qr {
        Err(AcapError::Qr(format!(
            "Detected QR code(s) in image, but none carried the ACAP '{QR_PREFIX}' prefix"
        )))
    } else {
        Err(AcapError::Qr(
            "No readable ACAP QR code detected in image".into(),
        ))
    }
}

/// Internal crate helper: decodes all QR symbols in a grayscale image (adding a temporary
/// white quiet-zone pad around tight XObject rasters) and returns `(text, [x_min, y_min, x_max, y_max])`
/// normalized to `0.0..=1.0` of the input image dimensions.
pub(crate) fn decode_all_qr_texts_from_luma(luma: &GrayImage) -> Vec<(String, [f64; 4])> {
    let (orig_w, orig_h) = luma.dimensions();
    if orig_w == 0 || orig_h == 0 {
        return Vec::new();
    }

    // Add a white quiet-zone margin so tight PDF Image XObjects lacking an internal quiet zone
    // still decode reliably via rqrr.
    let pad: u32 = 16;
    let padded_w = orig_w + 2 * pad;
    let padded_h = orig_h + 2 * pad;
    let mut padded = GrayImage::from_pixel(padded_w, padded_h, Luma([255u8]));
    for y in 0..orig_h {
        for x in 0..orig_w {
            padded.put_pixel(x + pad, y + pad, *luma.get_pixel(x, y));
        }
    }

    let mut results: Vec<(String, [f64; 4])> = Vec::new();

    collect_grids_greyscale(&padded, pad, orig_w, orig_h, &mut results);

    let base = otsu_threshold(&padded);
    for threshold in [
        base,
        base.saturating_sub(28).max(16),
        base.saturating_add(28).min(240),
    ] {
        collect_grids_bitmap(&padded, threshold, pad, orig_w, orig_h, &mut results);
    }

    if results.is_empty() {
        let stretched = contrast_stretch(&padded);
        collect_grids_greyscale(&stretched, pad, orig_w, orig_h, &mut results);
        let s_base = otsu_threshold(&stretched);
        collect_grids_bitmap(&stretched, s_base, pad, orig_w, orig_h, &mut results);
    }

    results
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn validate_logo_area_ratio(ratio: f64) -> Result<()> {
    if !ratio.is_finite() || ratio <= 0.0 {
        return Err(AcapError::Qr(format!(
            "Invalid QR logo_area_ratio ({ratio}): must be finite and greater than 0.0"
        )));
    }
    if ratio > MAX_LOGO_AREA_RATIO + 1e-12 {
        return Err(AcapError::QrLogoAreaTooLarge {
            ratio,
            max: MAX_LOGO_AREA_RATIO,
        });
    }
    Ok(())
}

fn build_level_h_qr(print_cose_bytes: &[u8]) -> Result<(QrCode, String, i16)> {
    if print_cose_bytes.is_empty() {
        return Err(AcapError::Qr(
            "Cannot encode empty print COSE payload into QR".into(),
        ));
    }

    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder
        .write_all(print_cose_bytes)
        .map_err(|e| AcapError::Qr(format!("Failed to zlib-compress print COSE payload: {e}")))?;
    let compressed = encoder
        .finish()
        .map_err(|e| AcapError::Qr(format!("Failed to finalize zlib stream: {e}")))?;

    let b45 = base45::encode(&compressed);
    let payload_string = format!("{QR_PREFIX}{b45}");

    let code = QrCode::with_error_correction_level(payload_string.as_bytes(), EcLevel::H).map_err(
        |e| {
            AcapError::Qr(format!(
                "Failed to construct Level-H QR code ({} chars): {e}",
                payload_string.len()
            ))
        },
    )?;

    let qr_version = match code.version() {
        Version::Normal(v) | Version::Micro(v) => v,
    };

    Ok((code, payload_string, qr_version))
}

fn render_qr_gray(code: &QrCode) -> GrayImage {
    let modules = code.width() as u32;
    let total_modules = modules + 2 * QR_QUIET_ZONE_MODULES;
    let img_size = total_modules * QR_MODULE_SCALE_PX;

    let mut img = GrayImage::from_pixel(img_size, img_size, Luma([255u8]));

    for my in 0..modules {
        for mx in 0..modules {
            if code[(mx as usize, my as usize)] == Color::Dark {
                let px_x = (mx + QR_QUIET_ZONE_MODULES) * QR_MODULE_SCALE_PX;
                let px_y = (my + QR_QUIET_ZONE_MODULES) * QR_MODULE_SCALE_PX;
                for dy in 0..QR_MODULE_SCALE_PX {
                    for dx in 0..QR_MODULE_SCALE_PX {
                        img.put_pixel(px_x + dx, px_y + dy, Luma([0u8]));
                    }
                }
            }
        }
    }

    img
}

fn render_qr_rgb_with_logo(
    code: &QrCode,
    logo_area_ratio: f64,
    logo_png: &[u8],
) -> Result<(RgbImage, f64)> {
    let modules = code.width() as u32;
    let total_modules = modules + 2 * QR_QUIET_ZONE_MODULES;
    let img_size = total_modules * QR_MODULE_SCALE_PX;

    // Compute largest square reserve box (including >= 1-module white pad on each side)
    // within `logo_area_ratio` while staying strictly clear of finder/separator/format zones.
    let max_by_area = (f64::from(modules) * logo_area_ratio.sqrt()).floor() as u32;
    let max_safe_for_finders = modules.saturating_sub(2 * MIN_LOGO_EDGE_CLEARANCE_MODULES);
    let mut pad_modules = max_by_area.min(max_safe_for_finders);

    while pad_modules > 0
        && (f64::from(pad_modules * pad_modules) / f64::from(modules * modules)) > logo_area_ratio
    {
        pad_modules -= 1;
    }

    // Match matrix parity (standard QR matrices are odd) so margins are perfectly symmetric.
    if modules % 2 == 1 && pad_modules.is_multiple_of(2) && pad_modules > 3 {
        pad_modules -= 1;
    }

    let margin_start = (modules.saturating_sub(pad_modules)) / 2;
    let margin_end = modules.saturating_sub(margin_start + pad_modules);
    if pad_modules < 3
        || margin_start < MIN_LOGO_EDGE_CLEARANCE_MODULES
        || margin_end < MIN_LOGO_EDGE_CLEARANCE_MODULES
    {
        return Err(AcapError::QrPreFlightUnreadable {
            reason: format!(
                "QR matrix ({modules}x{modules}) is too small to accommodate a center logo without intersecting finder/separator/format patterns"
            ),
        });
    }

    let actual_ratio = f64::from(pad_modules * pad_modules) / f64::from(modules * modules);

    // 1. Render base QR matrix as crisp opaque RGB8 (#000000 on #FFFFFF).
    let mut img = RgbImage::from_pixel(img_size, img_size, Rgb([255u8, 255u8, 255u8]));
    for my in 0..modules {
        for mx in 0..modules {
            if code[(mx as usize, my as usize)] == Color::Dark {
                let px_x = (mx + QR_QUIET_ZONE_MODULES) * QR_MODULE_SCALE_PX;
                let px_y = (my + QR_QUIET_ZONE_MODULES) * QR_MODULE_SCALE_PX;
                for dy in 0..QR_MODULE_SCALE_PX {
                    for dx in 0..QR_MODULE_SCALE_PX {
                        img.put_pixel(px_x + dx, px_y + dy, Rgb([0u8, 0u8, 0u8]));
                    }
                }
            }
        }
    }

    // 2. Clear central reserve box to pure opaque white (#FFFFFF).
    let reserve_x = (QR_QUIET_ZONE_MODULES + margin_start) * QR_MODULE_SCALE_PX;
    let reserve_y = (QR_QUIET_ZONE_MODULES + margin_start) * QR_MODULE_SCALE_PX;
    let reserve_px = pad_modules * QR_MODULE_SCALE_PX;
    for y in reserve_y..(reserve_y + reserve_px) {
        for x in reserve_x..(reserve_x + reserve_px) {
            img.put_pixel(x, y, Rgb([255u8, 255u8, 255u8]));
        }
    }

    // 3. Decode logo, composite onto pure opaque white, and fit cleanly inside the inner box
    //    leaving a >= 1-module white clear border on all four sides.
    let logo_dyn = image::load_from_memory(logo_png)
        .map_err(|e| AcapError::Qr(format!("Failed to decode center logo image: {e}")))?;
    let logo_rgb = composite_on_white(&logo_dyn)?;

    let inner_modules = pad_modules - 2;
    let inner_px = inner_modules * QR_MODULE_SCALE_PX;
    let resized_logo = resize_rgb_fit(&logo_rgb, inner_px, inner_px);
    let (lw, lh) = resized_logo.dimensions();

    let inner_x = reserve_x + QR_MODULE_SCALE_PX + (inner_px - lw) / 2;
    let inner_y = reserve_y + QR_MODULE_SCALE_PX + (inner_px - lh) / 2;

    for y in 0..lh {
        for x in 0..lw {
            img.put_pixel(inner_x + x, inner_y + y, *resized_logo.get_pixel(x, y));
        }
    }

    Ok((img, actual_ratio))
}

fn composite_on_white(dyn_img: &DynamicImage) -> Result<RgbImage> {
    let rgba = dyn_img.to_rgba8();
    let (w, h) = rgba.dimensions();
    if w == 0 || h == 0 {
        return Err(AcapError::Qr("Logo image has zero dimensions".into()));
    }

    let mut out = RgbImage::new(w, h);
    for (x, y, px) in rgba.enumerate_pixels() {
        let a = u16::from(px[3]);
        let inv_a = 255u16 - a;
        let r = ((u16::from(px[0]) * a + 255u16 * inv_a + 127u16) / 255u16) as u8;
        let g = ((u16::from(px[1]) * a + 255u16 * inv_a + 127u16) / 255u16) as u8;
        let b = ((u16::from(px[2]) * a + 255u16 * inv_a + 127u16) / 255u16) as u8;
        out.put_pixel(x, y, Rgb([r, g, b]));
    }
    Ok(out)
}

fn resize_rgb_fit(img: &RgbImage, max_w: u32, max_h: u32) -> RgbImage {
    let (w, h) = img.dimensions();
    if w == 0 || h == 0 {
        return img.clone();
    }
    let scale = (f64::from(max_w) / f64::from(w)).min(f64::from(max_h) / f64::from(h));
    let new_w = ((f64::from(w) * scale).round() as u32).clamp(1, max_w);
    let new_h = ((f64::from(h) * scale).round() as u32).clamp(1, max_h);
    resize(img, new_w, new_h, FilterType::Lanczos3)
}

fn encode_gray_png(img: &GrayImage) -> Result<Vec<u8>> {
    let mut png_bytes = Vec::new();
    let encoder = PngEncoder::new_with_quality(
        &mut png_bytes,
        CompressionType::Best,
        PngFilterType::Adaptive,
    );
    encoder
        .write_image(
            img.as_raw(),
            img.width(),
            img.height(),
            ExtendedColorType::L8,
        )
        .map_err(|e| AcapError::Qr(format!("Failed to encode grayscale QR PNG image: {e}")))?;
    Ok(png_bytes)
}

fn encode_rgb_png(img: &RgbImage) -> Result<Vec<u8>> {
    let mut png_bytes = Vec::new();
    let encoder = PngEncoder::new_with_quality(
        &mut png_bytes,
        CompressionType::Best,
        PngFilterType::Adaptive,
    );
    encoder
        .write_image(
            img.as_raw(),
            img.width(),
            img.height(),
            ExtendedColorType::Rgb8,
        )
        .map_err(|e| AcapError::Qr(format!("Failed to encode RGB PNG image: {e}")))?;
    Ok(png_bytes)
}

/// Runs Stage 2 Pre-Flight: resamples rendered QR luma to 300 DPI, applies mild 3x3 laser
/// toner-gain/edge-spread filtering, Otsu-rebinarizes, and verifies exact `print_cose_bytes`
/// recovery via `rqrr`.
fn run_preflight_300dpi_roundtrip(
    rendered_luma: &GrayImage,
    size_mm: f64,
    expected_print_cose: &[u8],
) -> Result<u32> {
    let sim_px = ((size_mm / 25.4) * 300.0).floor().max(1.0) as u32;
    let resampled = resize(rendered_luma, sim_px, sim_px, FilterType::Triangle);
    let spread = apply_toner_spread_3x3(&resampled);
    let thresh = otsu_threshold(&spread);

    let mut rebin = GrayImage::new(sim_px, sim_px);
    for (dst, &src) in rebin.as_mut().iter_mut().zip(spread.as_raw().iter()) {
        *dst = if src < thresh { 0u8 } else { 255u8 };
    }

    // Attempt decode on the exact 300 DPI binarized image first; if rqrr's low-resolution
    // integer finder heuristic misses a < 700 px raster, re-scan with 2x camera-sensor
    // oversampling of the degraded 300 DPI printout (without restoring any lost 300 DPI detail).
    let mut saw_non_acap = false;
    let scan_result = try_scan_all_modes(&rebin, &mut saw_non_acap)
        .or_else(|| {
            if sim_px < 700 {
                let up_rebin = resize(&rebin, sim_px * 2, sim_px * 2, FilterType::Triangle);
                try_scan_all_modes(&up_rebin, &mut saw_non_acap)
            } else {
                None
            }
        })
        .or_else(|| {
            if sim_px < 700 {
                let up_spread = resize(&spread, sim_px * 2, sim_px * 2, FilterType::Triangle);
                try_scan_all_modes(&up_spread, &mut saw_non_acap)
            } else {
                None
            }
        });

    match scan_result {
        Some(Ok((decoded, _raw_text))) => {
            if decoded == expected_print_cose {
                Ok(sim_px)
            } else {
                Err(AcapError::QrPreFlightUnreadable {
                    reason: format!(
                        "300 DPI round-trip payload ({} B) did not match original print_cose ({} B)",
                        decoded.len(),
                        expected_print_cose.len()
                    ),
                })
            }
        }
        Some(Err(e)) => Err(AcapError::QrPreFlightUnreadable {
            reason: format!("300 DPI round-trip AC1 decode failed: {e}"),
        }),
        None => Err(AcapError::QrPreFlightUnreadable {
            reason: format!(
                "rqrr could not decode AC1 QR at 300 DPI simulation ({sim_px}x{sim_px} px for {size_mm:.1} mm)"
            ),
        }),
    }
}

/// Applies a mild 3x3 edge-spread + toner dot-gain filter simulating 300 DPI laser printing:
/// `[1, 2, 1; 2, 48, 2; 1, 2, 1] / 60` combined with subtle darkening adjacent to dark ink.
fn apply_toner_spread_3x3(img: &GrayImage) -> GrayImage {
    let (w, h) = img.dimensions();
    if w == 0 || h == 0 {
        return img.clone();
    }
    let mut out = GrayImage::new(w, h);
    let max_x = w - 1;
    let max_y = h - 1;

    for y in 0..h {
        let ym = y.saturating_sub(1);
        let yp = (y + 1).min(max_y);
        for x in 0..w {
            let xm = x.saturating_sub(1);
            let xp = (x + 1).min(max_x);

            let c = u32::from(img.get_pixel(x, y)[0]);
            let n = u32::from(img.get_pixel(x, ym)[0]);
            let s = u32::from(img.get_pixel(x, yp)[0]);
            let w_px = u32::from(img.get_pixel(xm, y)[0]);
            let e_px = u32::from(img.get_pixel(xp, y)[0]);
            let nw = u32::from(img.get_pixel(xm, ym)[0]);
            let ne = u32::from(img.get_pixel(xp, ym)[0]);
            let sw = u32::from(img.get_pixel(xm, yp)[0]);
            let se = u32::from(img.get_pixel(xp, yp)[0]);

            let weighted = (48 * c + 2 * (n + s + w_px + e_px) + (nw + ne + sw + se) + 30) / 60;
            let min4 = n.min(s).min(w_px).min(e_px);
            let dot_gain = (255u32.saturating_sub(min4)) / 48;
            let final_v = weighted.saturating_sub(dot_gain).min(255) as u8;
            out.put_pixel(x, y, Luma([final_v]));
        }
    }
    out
}

/// Builds a deterministic, incompressible synthetic payload (~196 bytes) that reliably
/// generates a Version 15/16 Level-H QR code for company logo pre-flight testing (v1.6 §8.2).
fn synthetic_representative_v15_payload() -> (Vec<u8>, [u8; 32]) {
    let mut payload = Vec::with_capacity(196);
    // 6 chained SHA-256 digests (192 incompressible bytes) + 4 header bytes = 196 bytes
    // -> zlib ~207 bytes -> Base45 ~311 chars -> "AC1:" + 311 = 315 chars (Version 15 Level H, M=77).
    payload.extend_from_slice(b"\xD2\x84\x43\xA1");
    let mut prev: [u8; 32] = Sha256::digest(b"acap-v1.6-preflight-logo-seed").into();
    for _ in 0..6 {
        payload.extend_from_slice(&prev);
        prev = Sha256::digest(prev).into();
    }
    let env_hash: [u8; 32] = Sha256::digest(&payload).into();
    (payload, env_hash)
}

fn collect_grids_greyscale(
    padded: &GrayImage,
    pad: u32,
    orig_w: u32,
    orig_h: u32,
    results: &mut Vec<(String, [f64; 4])>,
) {
    let w = padded.width() as usize;
    let h = padded.height() as usize;
    let mut prepared =
        PreparedImage::prepare_from_greyscale(w, h, |x, y| padded.get_pixel(x as u32, y as u32)[0]);
    for grid in prepared.detect_grids() {
        let bbox = normalized_bounds_from_grid(&grid.bounds, pad, orig_w, orig_h);
        if let Ok((_meta, content)) = grid.decode() {
            push_dedup_qr(results, content, bbox);
        }
    }
}

fn collect_grids_bitmap(
    padded: &GrayImage,
    threshold: u8,
    pad: u32,
    orig_w: u32,
    orig_h: u32,
    results: &mut Vec<(String, [f64; 4])>,
) {
    let w = padded.width() as usize;
    let h = padded.height() as usize;
    let mut prepared = PreparedImage::prepare_from_bitmap(w, h, |x, y| {
        padded.get_pixel(x as u32, y as u32)[0] < threshold
    });
    for grid in prepared.detect_grids() {
        let bbox = normalized_bounds_from_grid(&grid.bounds, pad, orig_w, orig_h);
        if let Ok((_meta, content)) = grid.decode() {
            push_dedup_qr(results, content, bbox);
        }
    }
}

fn normalized_bounds_from_grid(
    bounds: &[rqrr::Point; 4],
    pad: u32,
    orig_w: u32,
    orig_h: u32,
) -> [f64; 4] {
    let pad_f = f64::from(pad);
    let ow = f64::from(orig_w.max(1));
    let oh = f64::from(orig_h.max(1));

    let min_x = bounds
        .iter()
        .map(|p| f64::from(p.x))
        .fold(f64::INFINITY, f64::min);
    let min_y = bounds
        .iter()
        .map(|p| f64::from(p.y))
        .fold(f64::INFINITY, f64::min);
    let max_x = bounds
        .iter()
        .map(|p| f64::from(p.x))
        .fold(f64::NEG_INFINITY, f64::max);
    let max_y = bounds
        .iter()
        .map(|p| f64::from(p.y))
        .fold(f64::NEG_INFINITY, f64::max);

    [
        ((min_x - pad_f) / ow).clamp(0.0, 1.0),
        ((min_y - pad_f) / oh).clamp(0.0, 1.0),
        ((max_x - pad_f) / ow).clamp(0.0, 1.0),
        ((max_y - pad_f) / oh).clamp(0.0, 1.0),
    ]
}

fn push_dedup_qr(results: &mut Vec<(String, [f64; 4])>, content: String, bbox: [f64; 4]) {
    let already_seen = results.iter().any(|(existing_text, eb)| {
        if existing_text != &content {
            return false;
        }
        let ix1 = eb[0].max(bbox[0]);
        let iy1 = eb[1].max(bbox[1]);
        let ix2 = eb[2].min(bbox[2]);
        let iy2 = eb[3].min(bbox[3]);
        if ix2 <= ix1 || iy2 <= iy1 {
            return false;
        }
        let inter = (ix2 - ix1) * (iy2 - iy1);
        let area_a = (eb[2] - eb[0]).max(0.0) * (eb[3] - eb[1]).max(0.0);
        let area_b = (bbox[2] - bbox[0]).max(0.0) * (bbox[3] - bbox[1]).max(0.0);
        let union = (area_a + area_b - inter).max(1e-9);
        (inter / union) > 0.25
    });
    if !already_seen {
        results.push((content, bbox));
    }
}

/// Scans a grayscale image using both `rqrr`'s built-in adaptive luminance binarizer
/// (best for uneven lighting/shadows) and Otsu global threshold binarization with
/// slight threshold offsets (immune to JPEG ringing and bilinear edge bleed on paper).
fn try_scan_all_modes(
    img: &GrayImage,
    saw_non_acap_qr: &mut bool,
) -> Option<Result<(Vec<u8>, String)>> {
    if let Some(res) = try_scan_luma(img, saw_non_acap_qr) {
        return Some(res);
    }

    let base = otsu_threshold(img);
    let thresholds = [
        base,
        base.saturating_sub(28).max(16),
        base.saturating_add(28).min(240),
    ];

    let w = img.width() as usize;
    let h = img.height() as usize;
    for threshold in thresholds {
        let mut prepared = PreparedImage::prepare_from_bitmap(w, h, |x, y| {
            img.get_pixel(x as u32, y as u32)[0] < threshold
        });
        for grid in prepared.detect_grids() {
            if let Ok((_meta, content)) = grid.decode() {
                let trimmed = content.trim();
                if trimmed.starts_with(QR_PREFIX) {
                    return Some(decode_qr_string(trimmed).map(|cose| (cose, trimmed.to_string())));
                } else {
                    *saw_non_acap_qr = true;
                }
            }
        }
    }
    None
}

/// Scans a grayscale image with `rqrr`'s adaptive threshold, returning `Some(Ok(...))` on
/// the first valid `AC1:` QR, `Some(Err(...))` immediately if an `AC1:` QR is detected but
/// fails Base45/zlib/bomb checks, or `None` if no `AC1:` grid was found.
fn try_scan_luma(img: &GrayImage, saw_non_acap_qr: &mut bool) -> Option<Result<(Vec<u8>, String)>> {
    let w = img.width() as usize;
    let h = img.height() as usize;
    let mut prepared =
        PreparedImage::prepare_from_greyscale(w, h, |x, y| img.get_pixel(x as u32, y as u32)[0]);
    for grid in prepared.detect_grids() {
        if let Ok((_meta, content)) = grid.decode() {
            let trimmed = content.trim();
            if trimmed.starts_with(QR_PREFIX) {
                return Some(decode_qr_string(trimmed).map(|cose| (cose, trimmed.to_string())));
            } else {
                *saw_non_acap_qr = true;
            }
        }
    }
    None
}

/// Computes Otsu's optimal global binarization threshold for a grayscale image.
fn otsu_threshold(img: &GrayImage) -> u8 {
    let raw = img.as_raw();
    if raw.is_empty() {
        return 128;
    }

    let mut hist = [0u64; 256];
    for &p in raw {
        hist[p as usize] += 1;
    }

    let total = raw.len() as f64;
    let mut sum_all = 0.0f64;
    for (i, &count) in hist.iter().enumerate() {
        sum_all += (i as f64) * (count as f64);
    }

    let mut sum_bg = 0.0f64;
    let mut weight_bg = 0.0f64;
    let mut max_var = -1.0f64;
    let mut best_lo = 128u16;
    let mut best_hi = 128u16;

    for (t, &count) in hist.iter().enumerate() {
        weight_bg += count as f64;
        if weight_bg == 0.0 {
            continue;
        }
        let weight_fg = total - weight_bg;
        if weight_fg == 0.0 {
            break;
        }
        sum_bg += (t as f64) * (count as f64);
        let mean_bg = sum_bg / weight_bg;
        let mean_fg = (sum_all - sum_bg) / weight_fg;
        let diff = mean_bg - mean_fg;
        let between_var = weight_bg * weight_fg * diff * diff;
        if between_var > max_var + 1e-6 {
            max_var = between_var;
            best_lo = t as u16;
            best_hi = t as u16;
        } else if (between_var - max_var).abs() <= 1e-6 {
            best_hi = t as u16;
        }
    }

    (((best_lo + best_hi) / 2) as u8).saturating_add(1)
}

/// Performs percentile-clamped linear contrast stretching to [0, 255] on a grayscale image
/// so washed-out or dimly lit photos separate dark QR modules cleanly from paper background.
fn contrast_stretch(img: &GrayImage) -> GrayImage {
    let raw = img.as_raw();
    if raw.is_empty() {
        return img.clone();
    }

    let mut hist = [0u64; 256];
    for &p in raw {
        hist[p as usize] += 1;
    }

    let total = raw.len() as u64;
    let low_thresh = total / 100; // 1st percentile
    let high_thresh = total.saturating_sub(total / 100); // 99th percentile

    let mut acc = 0u64;
    let mut min_v = 0u8;
    for (val, &count) in hist.iter().enumerate() {
        acc += count;
        if acc > low_thresh {
            min_v = val as u8;
            break;
        }
    }

    let mut acc_hi = 0u64;
    let mut max_v = 255u8;
    for (val, &count) in hist.iter().enumerate() {
        acc_hi += count;
        if acc_hi >= high_thresh {
            max_v = val as u8;
            break;
        }
    }

    if max_v <= min_v.saturating_add(8) {
        return img.clone();
    }

    let span = f32::from(max_v - min_v);
    let mut out = GrayImage::new(img.width(), img.height());
    for (dst, &src) in out.as_mut().iter_mut().zip(raw.iter()) {
        let clamped = src.clamp(min_v, max_v);
        let norm = ((f32::from(clamped - min_v) / span) * 255.0).round();
        *dst = norm.clamp(0.0, 255.0) as u8;
    }
    out
}

fn resize_max_dim(img: &GrayImage, target_max: u32) -> GrayImage {
    let (w, h) = img.dimensions();
    let max_dim = w.max(h);
    if max_dim <= target_max || max_dim == 0 {
        return img.clone();
    }
    let scale = f64::from(target_max) / f64::from(max_dim);
    let new_w = ((f64::from(w) * scale).round() as u32).max(1);
    let new_h = ((f64::from(h) * scale).round() as u32).max(1);
    resize(img, new_w, new_h, FilterType::Triangle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{Rgba, RgbaImage};

    fn make_rgba_test_logo(size: u32) -> Vec<u8> {
        let mut rgba = RgbaImage::from_pixel(size, size, Rgba([0, 0, 0, 0]));
        // Draw a bold colored corporate emblem with transparent outer corners.
        let margin = size / 6;
        for y in margin..(size - margin) {
            for x in margin..(size - margin) {
                let is_inner =
                    x > size / 3 && x < (2 * size) / 3 && y > size / 3 && y < (2 * size) / 3;
                let px = if is_inner {
                    Rgba([220, 48, 32, 255])
                } else {
                    Rgba([20, 75, 160, 230])
                };
                rgba.put_pixel(x, y, px);
            }
        }
        let mut buf = Vec::new();
        let enc = PngEncoder::new(&mut buf);
        enc.write_image(rgba.as_raw(), size, size, ExtendedColorType::Rgba8)
            .unwrap();
        buf
    }

    #[test]
    fn test_synthetic_representative_payload_is_v15_or_v16() {
        let (payload, hash) = synthetic_representative_v15_payload();
        let (_code, _s, version) = build_level_h_qr(&payload).unwrap();
        assert!(
            (15..=16).contains(&version),
            "expected representative payload to be QR Version 15 or 16, got Version {version}"
        );

        // Verify ALL practical sizes 24..=30 mm pass Stage 1 + Stage 2 with the recommended 14% logo,
        // and recommended-or-larger sizes (26..=30 mm, >= 0.30 mm/module) pass even at max 16% logo.
        let raw_logo = make_rgba_test_logo(128);
        for (ratio, sizes) in [
            (
                RECOMMENDED_LOGO_AREA_RATIO,
                &[24.0, 25.0, 26.0, 27.0, 28.0, 29.0, 30.0][..],
            ),
            (MAX_LOGO_AREA_RATIO, &[26.0, 27.0, 28.0, 29.0, 30.0][..]),
        ] {
            let style = QrVisualStyle {
                caption_mode: QrCaptionMode::CompactCode,
                use_company_logo: true,
                logo_area_ratio: ratio,
                border: false,
            };
            for &sz in sizes {
                let (_, report) =
                    encode_print_qr_with_style(&payload, &hash, &style, sz, Some(&raw_logo))
                        .unwrap_or_else(|e| {
                            panic!("expected V{version} at {sz} mm (logo ratio {ratio}) to pass pre-flight, got: {e}")
                        });
                assert!(report.passed && report.decoded_roundtrip_ok);
            }
        }
    }

    #[test]
    fn test_preflight_stage2_rejects_corrupted_unreadable_qr() {
        let (payload, _) = synthetic_representative_v15_payload();
        let (code, _, _) = build_level_h_qr(&payload).unwrap();
        let mut damaged = render_qr_gray(&code);
        // White out 50% of the QR center (far beyond Level-H 30% error correction capacity).
        let (w, h) = damaged.dimensions();
        for y in (h / 5)..(4 * h / 5) {
            for x in (w / 5)..(4 * w / 5) {
                damaged.put_pixel(x, y, Luma([255u8]));
            }
        }
        let err = run_preflight_300dpi_roundtrip(&damaged, 28.0, &payload).unwrap_err();
        assert!(matches!(err, AcapError::QrPreFlightUnreadable { .. }));
    }

    #[test]
    fn test_encode_with_style_and_center_logo_passes_preflight() {
        let (payload, hash) = synthetic_representative_v15_payload();
        let raw_logo = make_rgba_test_logo(128);
        let (norm_logo, sha_hex) =
            normalize_and_validate_company_logo(&raw_logo, RECOMMENDED_LOGO_AREA_RATIO)
                .expect("logo normalization and pre-flight validation must succeed");
        assert!(norm_logo.len() <= MAX_COMPANY_LOGO_PNG_BYTES);
        assert_eq!(sha_hex.len(), 64);

        // Verify normalized logo is opaque RGB8 with white background at corner (0, 0).
        let decoded_logo = image::load_from_memory(&norm_logo).unwrap();
        assert_eq!(decoded_logo.color(), image::ColorType::Rgb8);
        let rgb = decoded_logo.to_rgb8();
        assert_eq!(*rgb.get_pixel(0, 0), Rgb([255, 255, 255]));

        let style = QrVisualStyle {
            caption_mode: QrCaptionMode::CompactCode,
            use_company_logo: true,
            logo_area_ratio: RECOMMENDED_LOGO_AREA_RATIO,
            border: false,
        };
        let (artifact, report) =
            encode_print_qr_with_style(&payload, &hash, &style, 25.0, Some(&norm_logo))
                .expect("25 mm V15/V16 QR with 14% center logo must pass pre-flight");

        assert!(report.passed);
        assert!(report.decoded_roundtrip_ok);
        assert!(report.module_size_mm >= MIN_MODULE_SIZE_MM);
        assert!(
            report.logo_area_ratio > 0.0 && report.logo_area_ratio <= RECOMMENDED_LOGO_AREA_RATIO
        );
        assert!(report.simulated_300dpi_px > 200);

        // Rendered QR image is RGB8 and decodes back to exact print_cose bytes.
        let qr_img = image::load_from_memory(&artifact.png_bytes).unwrap();
        assert_eq!(qr_img.color(), image::ColorType::Rgb8);
        let (decoded, _) = decode_print_qr_image(&artifact.png_bytes).unwrap();
        assert_eq!(decoded, payload);
    }

    #[test]
    fn test_logo_area_ratio_over_max_rejected() {
        let (payload, hash) = synthetic_representative_v15_payload();
        let raw_logo = make_rgba_test_logo(64);
        let style = QrVisualStyle {
            use_company_logo: true,
            logo_area_ratio: 0.20,
            ..QrVisualStyle::default()
        };

        let err =
            encode_print_qr_with_style(&payload, &hash, &style, 26.0, Some(&raw_logo)).unwrap_err();
        assert!(
            matches!(
                err,
                AcapError::QrLogoAreaTooLarge { ratio, max }
                if (ratio - 0.20).abs() < 1e-9 && (max - MAX_LOGO_AREA_RATIO).abs() < 1e-9
            ),
            "expected QrLogoAreaTooLarge, got: {err:?}"
        );

        let norm_err = normalize_and_validate_company_logo(&raw_logo, 0.20).unwrap_err();
        assert!(matches!(norm_err, AcapError::QrLogoAreaTooLarge { .. }));
    }

    #[test]
    fn test_module_size_too_small_rejected() {
        let (payload, hash) = synthetic_representative_v15_payload();
        let style = QrVisualStyle::default();
        let err = encode_print_qr_with_style(&payload, &hash, &style, 12.0, None).unwrap_err();
        assert!(
            matches!(
                err,
                AcapError::QrModuleTooSmall {
                    actual_mm,
                    min_mm,
                    recommended_size_mm
                } if actual_mm < MIN_MODULE_SIZE_MM
                    && (min_mm - MIN_MODULE_SIZE_MM).abs() < 1e-9
                    && recommended_size_mm >= 24.0
            ),
            "expected QrModuleTooSmall, got: {err:?}"
        );
    }

    #[test]
    fn test_qr_visual_style_serde_defaults() {
        let parsed: QrVisualStyle = serde_json::from_str("{}").unwrap();
        assert_eq!(parsed, QrVisualStyle::default());
        assert_eq!(parsed.caption_mode, QrCaptionMode::CompactCode);
        assert!(!parsed.use_company_logo);
        assert!((parsed.logo_area_ratio - 0.14).abs() < 1e-9);
        assert!(!parsed.border);
    }
}
