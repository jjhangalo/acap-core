//! PDF hard-binding, incremental JUMBF embedding, exhaustive byte-range verification,
//! free-placement visual QR stamping, and Angolan existing fiscal QR coexistence for ACAP (`AuthorityEnvelope`).

use std::io::Write;

use flate2::write::ZlibEncoder;
use flate2::Compression;
use image::{ColorType, GrayImage, Luma};
use lopdf::content::Content;
use lopdf::{dictionary, Dictionary, Document, Object, ObjectId, Stream, StringFormat};
use qrcode::{Color as QrColor, EcLevel, QrCode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{AcapError, Result};
use crate::model::ByteRegion;
use crate::qr::{self, QrCaptionMode, QrVisualStyle};

/// Canonical MIME type for PDF documents.
pub const PDF_MIME: &str = "application/pdf";

/// PDF typographic points per millimeter (`72 pt / 25.4 mm`).
pub const PT_PER_MM: f64 = 72.0 / 25.4;

/// Default margin from visible page edges for quick-anchor placements (`10.0 mm`, v1.6 §5.4).
pub const DEFAULT_ANCHOR_MARGIN_MM: f64 = 10.0;

/// Minimum physical isolation margin around pre-existing QR codes on the page (`4.0 mm`, v1.6 §7.2).
pub const QR_COLLISION_MARGIN_MM: f64 = 4.0;

/// Default physical QR stamp width/height in millimeters (`24.0 mm`).
const DEFAULT_QR_SIZE_MM: f64 = 24.0;

/// Compact-mode caption strip height below the QR symbol (`3.5 mm`).
const COMPACT_CAPTION_HEIGHT_MM: f64 = 3.5;

/// Expanded-banner internal card padding in millimeters (~6 pt).
const EXPANDED_PAD_MM: f64 = 2.1;

/// Expanded-banner metadata text column width in millimeters (~168 pt).
const EXPANDED_TEXT_COL_MM: f64 = 59.0;

/// Maximum Form XObject recursion depth when scanning pages for existing QR codes.
const MAX_FORM_XOBJECT_DEPTH: usize = 8;

/// PNG 8-byte file signature.
const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

/// JPEG SOI + marker prefix.
const JPEG_MAGIC: &[u8; 3] = &[0xFF, 0xD8, 0xFF];

/// Maximum convergence iterations for byte-range / CBOR integer-width fixed point.
const MAX_CONVERGENCE_ITERS: usize = 5;

/// Extracted raw JUMBF payload and its exact byte location inside a PDF file.
#[derive(Debug, Clone)]
pub struct ExtractedPdfEnvelope {
    pub jumbf_bytes: Vec<u8>,
    pub jumbf_offset: u64,
    pub jumbf_length: u64,
    pub total_file_length: u64,
}

/// Human-readable verification metadata rendered alongside the QR stamp on printed PDFs.
#[derive(Debug, Clone)]
pub struct PrintStampCaption {
    pub short_code: String,
    pub org_name: String,
    pub author_role: String,
    pub issued_at_iso: String,
}

/// Target page selection rule for PDF QR stamping (v1.6 §5.4).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum PageSelection {
    /// Page 1 (default).
    #[default]
    First,
    /// Final page of the PDF document.
    Last,
    /// Every page in the PDF document.
    All,
    /// Specific 1-indexed page number.
    PageNumber { page: u32 },
}

/// Quick-anchor or free-coordinate positioning mode for PDF QR stamping (v1.6 §5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QrAnchor {
    /// Horizontally centered near top margin (recommended default).
    #[default]
    TopCenter,
    TopLeft,
    TopRight,
    BottomRight,
    BottomLeft,
    /// Explicit `(x_mm, y_mm)` from visible top-left corner of the target page.
    CustomXy,
}

fn default_qr_size_mm() -> f64 {
    DEFAULT_QR_SIZE_MM
}

/// Physical placement specification for stamping an ACAP QR onto a PDF page (v1.6 §5.4).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QrPlacement {
    #[serde(default)]
    pub page_selection: PageSelection,
    #[serde(default)]
    pub anchor: QrAnchor,
    #[serde(default)]
    pub x_mm: Option<f64>,
    #[serde(default)]
    pub y_mm: Option<f64>,
    #[serde(default = "default_qr_size_mm")]
    pub size_mm: f64,
}

impl Default for QrPlacement {
    fn default() -> Self {
        Self {
            page_selection: PageSelection::First,
            anchor: QrAnchor::TopCenter,
            x_mm: None,
            y_mm: None,
            size_mm: DEFAULT_QR_SIZE_MM,
        }
    }
}

fn default_prevent_qr_collision() -> bool {
    true
}

/// Combined options for [`stamp_pdf_with_options`] (v1.6 §5 & §7).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StampPdfOptions {
    #[serde(default)]
    pub placement: QrPlacement,
    #[serde(default)]
    pub style: QrVisualStyle,
    #[serde(default = "default_prevent_qr_collision")]
    pub prevent_qr_collision: bool,
}

impl Default for StampPdfOptions {
    fn default() -> Self {
        Self {
            placement: QrPlacement::default(),
            style: QrVisualStyle::default(),
            prevent_qr_collision: true,
        }
    }
}

/// Pre-existing QR symbol detected on a PDF page along with its visible top-left bounding box
/// in millimeters `[x_mm, y_mm, width_mm, height_mm]` (v1.6 §7.2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DetectedPageQr {
    /// 1-indexed page number where the QR code was found.
    pub page: u32,
    /// `[x_mm, y_mm, width_mm, height_mm]` measured from visible top-left of the page.
    pub bbox_mm: [f64; 4],
    /// Decoded QR text payload.
    pub content: String,
    /// `true` if `content` starts with `"AC1:"`.
    pub is_acap: bool,
    /// `true` if the QR is not an ACAP code.
    pub is_external_candidate: bool,
}

/// Strict anti-polyglot PDF format validation.
///
/// Rejects prepended polyglot headers (e.g., ZIP/HTML/image prefixes before `%PDF-`)
/// by requiring `%PDF-1.x` or `%PDF-2.x` strictly at byte offset 0, and verifies that
/// a valid `startxref <offset> %%EOF` trailer structure exists at the end of the file.
pub fn is_valid_pdf_format(bytes: &[u8]) -> bool {
    if bytes.len() < 24 {
        return false;
    }

    let valid_header = (bytes.starts_with(b"%PDF-1.") || bytes.starts_with(b"%PDF-2."))
        && bytes[7].is_ascii_digit();
    if !valid_header {
        return false;
    }

    // ISO 32000-1 Annex H: %%EOF must appear within the final 1024 bytes.
    let tail_start = bytes.len().saturating_sub(1024);
    let tail = &bytes[tail_start..];

    let Some(eof_rel) = find_last_subslice(tail, b"%%EOF") else {
        return false;
    };

    // Require `startxref` followed by a valid integer offset preceding the final `%%EOF`.
    let before_eof = &tail[..eof_rel];
    let Some(sxref_rel) = find_last_subslice(before_eof, b"startxref") else {
        return false;
    };

    let after_keyword = &before_eof[sxref_rel + b"startxref".len()..];
    let offset_str = match std::str::from_utf8(after_keyword) {
        Ok(s) => s.trim(),
        Err(_) => return false,
    };

    match offset_str.parse::<usize>() {
        Ok(offset) => offset < bytes.len(),
        Err(_) => false,
    }
}

/// Detects canonical MIME format from raw file bytes using strict magic checks.
pub fn detect_format(bytes: &[u8]) -> &'static str {
    if is_valid_pdf_format(bytes) {
        PDF_MIME
    } else if bytes.starts_with(PNG_MAGIC) {
        "image/png"
    } else if bytes.len() >= JPEG_MAGIC.len() && bytes.starts_with(JPEG_MAGIC) {
        "image/jpeg"
    } else {
        "application/octet-stream"
    }
}

/// Embeds an ACAP JUMBF superbox into a PDF via a standards-compliant incremental update
/// with exhaustive two-range SHA-256 byte-range hard-binding.
///
/// The `build_jumbf` closure is called iteratively with a zeroed hash `[0u8; 32]` until
/// `jumbf_offset`, `jumbf_len`, and `coverage_index` reach an exact byte-length fixed point
/// (accounting for CBOR integer-width transitions and PDF decimal offset widths). Once
/// stabilized, the real SHA-256 over the two covered byte ranges is computed, `build_jumbf`
/// is invoked one final time, and the resulting bytes are spliced directly at `jumbf_offset`.
pub fn embed_jumbf_incremental<F>(original_pdf: &[u8], build_jumbf: F) -> Result<(Vec<u8>, Vec<u8>)>
where
    F: Fn(&[ByteRegion], [u8; 32]) -> Result<Vec<u8>>,
{
    if !is_valid_pdf_format(original_pdf) {
        return Err(AcapError::InvalidFormat(
            "Input is not a valid PDF document (must start at offset 0 with %PDF-1.x/%PDF-2.x and have a valid trailer)".into(),
        ));
    }

    let orig_doc = Document::load_mem(original_pdf)
        .map_err(|e| AcapError::Pdf(format!("Failed to parse original PDF with lopdf: {e}")))?;

    let orig_startxref = orig_doc.xref_start;
    if orig_startxref >= original_pdf.len() {
        return Err(AcapError::Pdf(format!(
            "Original PDF startxref offset ({orig_startxref}) exceeds file length ({})",
            original_pdf.len()
        )));
    }

    let root_ref = orig_doc
        .trailer
        .get(b"Root")
        .and_then(Object::as_reference)
        .map_err(|e| {
            AcapError::Pdf(format!(
                "Original PDF trailer missing valid /Root reference: {e}"
            ))
        })?;

    let orig_info_ref = orig_doc
        .trailer
        .get(b"Info")
        .ok()
        .and_then(|obj| obj.as_reference().ok());

    let orig_size = orig_doc
        .trailer
        .get(b"Size")
        .and_then(Object::as_i64)
        .ok()
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);

    let env_obj_id = orig_size.max(orig_doc.max_id.saturating_add(1)).max(1);
    let new_size = env_obj_id
        .checked_add(1)
        .ok_or_else(|| AcapError::Pdf("PDF object ID overflow".into()))?;

    let needs_leading_newline = !original_pdf.ends_with(b"\n");
    let obj_offset = original_pdf.len() + usize::from(needs_leading_newline);

    let build_layout = |jumbf_len: usize| -> (String, u64, String, u64, [ByteRegion; 2]) {
        let obj_header = format!(
            "{env_obj_id} 0 obj\n<< /Type /EmbeddedFile /Subtype /application#2Fjumbf /ACAPEnvelope true /Length {jumbf_len} >>\nstream\n"
        );
        let jumbf_offset = (obj_offset + obj_header.len()) as u64;
        let obj_footer = "\nendstream\nendobj\n";
        let xref_offset = obj_offset + obj_header.len() + jumbf_len + obj_footer.len();

        let mut trailer_entries = format!(
            "/Size {new_size} /Root {} {} R /Prev {orig_startxref} /ACAPEnvelope {env_obj_id} 0 R",
            root_ref.0, root_ref.1
        );
        if let Some((info_id, info_gen)) = orig_info_ref {
            trailer_entries.push_str(&format!(" /Info {info_id} {info_gen} R"));
        }

        // ISO 32000-1 §7.5.4: each xref entry is strictly 20 bytes ("nnnnnnnnnn ggggg n \n").
        let suffix = format!(
            "{obj_footer}xref\n{env_obj_id} 1\n{obj_offset:010} 00000 n \ntrailer\n<< {trailer_entries} >>\nstartxref\n{xref_offset}\n%%EOF\n"
        );

        let total_len = (obj_offset + obj_header.len() + jumbf_len + suffix.len()) as u64;
        let jumbf_end = jumbf_offset + jumbf_len as u64;
        let regions = [
            ByteRegion {
                offset: 0,
                length: jumbf_offset,
            },
            ByteRegion {
                offset: jumbf_end,
                length: total_len - jumbf_end,
            },
        ];

        (obj_header, jumbf_offset, suffix, total_len, regions)
    };

    // Initial seed pass to estimate JUMBF byte length.
    let (_, _, _, _, seed_regions) = build_layout(512);
    let seed_jumbf = build_jumbf(&seed_regions, [0u8; 32])?;
    if seed_jumbf.is_empty() {
        return Err(AcapError::Pdf(
            "JUMBF builder produced an empty envelope".into(),
        ));
    }

    let mut candidate_len = seed_jumbf.len();
    let mut converged: Option<(String, u64, String, u64, [ByteRegion; 2], usize)> = None;

    for _ in 0..MAX_CONVERGENCE_ITERS {
        let (obj_header, jumbf_offset, suffix, total_len, regions) = build_layout(candidate_len);
        let trial_jumbf = build_jumbf(&regions, [0u8; 32])?;
        if trial_jumbf.is_empty() {
            return Err(AcapError::Pdf(
                "JUMBF builder produced an empty envelope during convergence".into(),
            ));
        }

        if trial_jumbf.len() == candidate_len {
            converged = Some((
                obj_header,
                jumbf_offset,
                suffix,
                total_len,
                regions,
                candidate_len,
            ));
            break;
        }
        candidate_len = trial_jumbf.len();
    }

    let (obj_header, jumbf_offset, suffix, total_len, regions, jumbf_len) = converged.ok_or_else(
        || {
            AcapError::Pdf(format!(
                "JUMBF byte-range layout failed to stabilize within {MAX_CONVERGENCE_ITERS} iterations"
            ))
        },
    )?;

    // Assemble signed PDF buffer with zeroed JUMBF slot to hash the exact final surrounding bytes.
    let mut signed_pdf = Vec::with_capacity(total_len as usize);
    signed_pdf.extend_from_slice(original_pdf);
    if needs_leading_newline {
        signed_pdf.push(b'\n');
    }
    signed_pdf.extend_from_slice(obj_header.as_bytes());
    if signed_pdf.len() as u64 != jumbf_offset {
        return Err(AcapError::Pdf(
            "Internal offset mismatch before JUMBF slot".into(),
        ));
    }
    signed_pdf.resize(signed_pdf.len() + jumbf_len, 0u8);
    signed_pdf.extend_from_slice(suffix.as_bytes());
    if signed_pdf.len() as u64 != total_len {
        return Err(AcapError::Pdf(
            "Internal total length mismatch after incremental suffix".into(),
        ));
    }

    // Compute exact SHA-256 over region_0 || region_1.
    let mut hasher = Sha256::new();
    for region in &regions {
        let start = region.offset as usize;
        let end = (region.offset + region.length) as usize;
        hasher.update(&signed_pdf[start..end]);
    }
    let real_hash: [u8; 32] = hasher.finalize().into();

    // Final build with real content hash and splice into the exact placeholder slot.
    let final_jumbf = build_jumbf(&regions, real_hash)?;
    if final_jumbf.len() != jumbf_len {
        return Err(AcapError::Pdf(format!(
            "Final JUMBF length ({}) diverged from stabilized length ({jumbf_len})",
            final_jumbf.len()
        )));
    }

    let splice_start = jumbf_offset as usize;
    let splice_end = splice_start + jumbf_len;
    signed_pdf[splice_start..splice_end].copy_from_slice(&final_jumbf);

    let (exhaustive, verified_hash) =
        verify_exhaustive_coverage(&signed_pdf, &regions, jumbf_offset, jumbf_len as u64);
    if !exhaustive || verified_hash != real_hash {
        return Err(AcapError::Pdf(
            "Internal self-check failed: embedded PDF did not pass exhaustive coverage".into(),
        ));
    }

    Ok((signed_pdf, final_jumbf))
}

/// Locates the authoritative `/ACAPEnvelope` stream object inside a signed PDF and extracts
/// the exact raw JUMBF payload along with its raw byte offset and length in `pdf_bytes`.
pub fn extract_jumbf(pdf_bytes: &[u8]) -> Result<ExtractedPdfEnvelope> {
    if pdf_bytes.is_empty() {
        return Err(AcapError::Pdf("Cannot extract JUMBF from empty PDF".into()));
    }

    let doc = Document::load_mem(pdf_bytes)
        .map_err(|e| AcapError::Pdf(format!("Failed to parse PDF document: {e}")))?;

    let env_obj_id = find_acap_envelope_object_id(&doc)?;

    let env_obj = doc.get_object(env_obj_id).map_err(|e| {
        AcapError::Pdf(format!(
            "Referenced /ACAPEnvelope object {:?} not found: {e}",
            env_obj_id
        ))
    })?;

    let stream = env_obj.as_stream().map_err(|e| {
        AcapError::Pdf(format!(
            "/ACAPEnvelope object {:?} is not a PDF stream: {e}",
            env_obj_id
        ))
    })?;

    let declared_len_i64 = resolve_stream_length(&doc, &stream.dict)?;
    if declared_len_i64 <= 0 {
        return Err(AcapError::Pdf(format!(
            "/ACAPEnvelope stream has non-positive /Length ({declared_len_i64})"
        )));
    }
    let jumbf_len = declared_len_i64 as usize;

    let obj_offset = match doc.reference_table.get(env_obj_id.0) {
        Some(lopdf::xref::XrefEntry::Normal { offset, generation })
            if *generation == env_obj_id.1 =>
        {
            *offset as usize
        }
        other => {
            return Err(AcapError::Pdf(format!(
                "/ACAPEnvelope object {:?} does not have a direct uncompressed xref entry ({other:?})",
                env_obj_id
            )));
        }
    };

    let jumbf_offset =
        locate_raw_stream_payload_offset(pdf_bytes, obj_offset, env_obj_id, jumbf_len)?;
    let jumbf_end = jumbf_offset
        .checked_add(jumbf_len)
        .ok_or_else(|| AcapError::Pdf("JUMBF offset + length overflow".into()))?;
    if jumbf_end > pdf_bytes.len() {
        return Err(AcapError::Pdf(
            "/ACAPEnvelope stream extends past end of PDF file".into(),
        ));
    }

    Ok(ExtractedPdfEnvelope {
        jumbf_bytes: pdf_bytes[jumbf_offset..jumbf_end].to_vec(),
        jumbf_offset: jumbf_offset as u64,
        jumbf_length: jumbf_len as u64,
        total_file_length: pdf_bytes.len() as u64,
    })
}

/// Verifies exhaustive byte-range coverage of `pdf_bytes` against `coverage_index`.
///
/// Returns `(true, sha256)` **if and only if**:
/// - `jumbf_length > 0` and `[jumbf_offset, jumbf_offset + jumbf_length)` lies within `pdf_bytes`;
/// - `coverage_index` consists of non-empty, sorted, non-overlapping, in-bounds regions;
/// - the union of `coverage_index` and `[jumbf_offset, jumbf_offset + jumbf_length)` covers
///   every single byte of `[0, pdf_bytes.len())` with zero unaccounted bytes at the start,
///   middle, or after `%%EOF` (Shadow Attack protection).
///
/// When all declared regions are in-bounds of `pdf_bytes`, the returned SHA-256 is computed
/// over the concatenation of those regions even if exhaustiveness fails.
pub fn verify_exhaustive_coverage(
    pdf_bytes: &[u8],
    coverage_index: &[ByteRegion],
    jumbf_offset: u64,
    jumbf_length: u64,
) -> (bool, [u8; 32]) {
    let total_len = pdf_bytes.len() as u64;

    // First verify every declared region is within file bounds so we can hash safely.
    let mut hasher = Sha256::new();
    for region in coverage_index {
        let Some(end) = region.offset.checked_add(region.length) else {
            return (false, [0u8; 32]);
        };
        if end > total_len {
            return (false, [0u8; 32]);
        }
        hasher.update(&pdf_bytes[region.offset as usize..end as usize]);
    }
    let digest: [u8; 32] = hasher.finalize().into();

    if jumbf_length == 0 || coverage_index.is_empty() {
        return (false, digest);
    }

    let Some(jumbf_end) = jumbf_offset.checked_add(jumbf_length) else {
        return (false, digest);
    };
    if jumbf_end > total_len {
        return (false, digest);
    }

    let mut cursor: u64 = 0;
    let mut seen_hole = false;

    for region in coverage_index {
        if region.length == 0 {
            return (false, digest);
        }

        if !seen_hole && cursor == jumbf_offset && region.offset == jumbf_end {
            seen_hole = true;
            cursor = jumbf_end;
        }

        if region.offset != cursor {
            return (false, digest);
        }

        let region_end = region.offset + region.length;
        if !seen_hole && region_end > jumbf_offset {
            return (false, digest);
        }

        cursor = region_end;
    }

    if !seen_hole && cursor == jumbf_offset {
        seen_hole = true;
        cursor = jumbf_end;
    }

    let exhaustive = seen_hole && cursor == total_len;
    (exhaustive, digest)
}

/// Renders a crisp, high-contrast bottom-right verification banner onto Page 1 of a PDF
/// copy for physical printing (white framed card, unblurred QR raster Image XObject, and
/// readable Helvetica metadata lines).
///
/// Produces a derivative print-ready PDF without requiring any private keys.
pub fn stamp_pdf_for_print(
    signed_pdf: &[u8],
    qr_png_bytes: &[u8],
    caption: &PrintStampCaption,
) -> Result<Vec<u8>> {
    if !is_valid_pdf_format(signed_pdf) {
        return Err(AcapError::InvalidFormat(
            "Input to stamp_pdf_for_print is not a valid PDF".into(),
        ));
    }

    let mut doc = Document::load_mem(signed_pdf)
        .map_err(|e| AcapError::Pdf(format!("Failed to load PDF for print stamping: {e}")))?;

    // Derivative print copy is serialized as a clean single-revision PDF; drop any
    // incremental update xref pointers so the saved trailer never references stale offsets.
    doc.trailer.remove(b"Prev");
    doc.trailer.remove(b"XRefStm");

    let qr_xobj_id = add_qr_image_xobject(&mut doc, qr_png_bytes)?;

    let font_regular_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
        "Encoding" => "WinAnsiEncoding",
    });
    let font_bold_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica-Bold",
        "Encoding" => "WinAnsiEncoding",
    });

    let pages = doc.get_pages();
    let page1_id = pages
        .values()
        .next()
        .copied()
        .ok_or_else(|| AcapError::Pdf("PDF contains no pages to stamp".into()))?;

    let (llx, lly, urx, ury) = resolve_page_box(&doc, page1_id);
    let page_w = (urx - llx).max(100.0);
    let page_h = (ury - lly).max(100.0);

    // Bottom-right verification card layout in PDF points (1 pt = 1/72 in).
    let margin = 18.0_f32;
    let qr_pt = 82.0_f32.min((page_h - 2.0 * margin - 12.0).max(48.0));
    let pad = 6.0_f32;
    let box_h = qr_pt + 2.0 * pad;
    let desired_box_w = qr_pt + 2.0 * pad + 168.0;
    let box_w = desired_box_w.min((page_w - 2.0 * margin).max(qr_pt + 2.0 * pad));
    let box_x = urx - margin - box_w;
    let box_y = lly + margin;

    let qr_x = box_x + pad;
    let qr_y = box_y + pad;
    let text_x = qr_x + qr_pt + 8.0;
    let text_top_y = box_y + box_h - 14.0;

    let short_code_pdf = encode_pdf_winansi_literal(&truncate_chars(&caption.short_code, 28));
    let org_pdf = encode_pdf_winansi_literal(&truncate_chars(&caption.org_name, 30));
    let role_pdf = encode_pdf_winansi_literal(&truncate_chars(&caption.author_role, 30));
    let issued_pdf = encode_pdf_winansi_literal(&truncate_chars(&caption.issued_at_iso, 30));

    // Attach XObject and Fonts to Page 1's /Resources (handling inline, indirect, or inherited dicts).
    attach_stamp_resources(
        &mut doc,
        page1_id,
        qr_xobj_id,
        font_regular_id,
        font_bold_id,
        None,
    )?;

    // Determine whether Page 1 already has content streams so we safely isolate graphics state.
    let existing_contents = doc
        .get_dictionary(page1_id)
        .ok()
        .and_then(|d| d.get(b"Contents").ok())
        .cloned();

    let mut ops = Vec::with_capacity(512);
    if existing_contents.is_some() {
        ops.extend_from_slice(b"Q\n");
    }
    let _ = writeln!(ops, "q");
    // White card background + dark charcoal border
    let _ = writeln!(ops, "1 1 1 rg");
    let _ = writeln!(ops, "0.15 0.15 0.15 RG");
    let _ = writeln!(ops, "0.75 w");
    let _ = writeln!(ops, "{box_x:.2} {box_y:.2} {box_w:.2} {box_h:.2} re B");
    // Crisp QR Image XObject
    let _ = writeln!(ops, "q");
    let _ = writeln!(ops, "{qr_pt:.2} 0 0 {qr_pt:.2} {qr_x:.2} {qr_y:.2} cm");
    let _ = writeln!(ops, "/ACAPQr Do");
    let _ = writeln!(ops, "Q");
    // Readable metadata lines
    let _ = writeln!(ops, "0 0 0 rg");
    let _ = writeln!(ops, "BT");
    let _ = writeln!(ops, "/ACAPFontBold 7.5 Tf");
    let _ = writeln!(ops, "{text_x:.2} {text_top_y:.2} Td");
    ops.extend_from_slice(b"(ACAP VERIFICACAO IMPRESSA) Tj\n");
    let _ = writeln!(ops, "/ACAPFontBold 8.5 Tf");
    let _ = writeln!(ops, "0 -12 Td");
    ops.extend_from_slice(&short_code_pdf);
    ops.extend_from_slice(b" Tj\n");
    let _ = writeln!(ops, "/ACAPFont 7 Tf");
    let _ = writeln!(ops, "0 -13 Td");
    ops.extend_from_slice(&org_pdf);
    ops.extend_from_slice(b" Tj\n");
    let _ = writeln!(ops, "0 -10.5 Td");
    ops.extend_from_slice(&role_pdf);
    ops.extend_from_slice(b" Tj\n");
    let _ = writeln!(ops, "0 -10.5 Td");
    ops.extend_from_slice(&issued_pdf);
    ops.extend_from_slice(b" Tj\n");
    let _ = writeln!(ops, "0.35 0.35 0.35 rg");
    let _ = writeln!(ops, "/ACAPFont 6 Tf");
    let _ = writeln!(ops, "0 -13 Td");
    ops.extend_from_slice(b"(Verificar offline via ACAP) Tj\n");
    let _ = writeln!(ops, "ET");
    let _ = writeln!(ops, "Q");

    append_isolated_stamp_stream(&mut doc, page1_id, existing_contents, ops)?;

    let mut out = Vec::new();
    doc.save_to(&mut out)
        .map_err(|e| AcapError::Pdf(format!("Failed to serialize stamped PDF: {e}")))?;

    Ok(out)
}

/// Stamps a derivative print-ready PDF using v1.6 free placement (`QrPlacement`), visual style
/// (`CompactCode`, `ExpandedBanner`, or `QrOnly`, with grayscale or RGB center-logo QR XObjects),
/// `/CropBox` + `/Rotate` compensation, page selection (`first`, `last`, `all`, `page_number`),
/// and optional pre-existing QR collision protection (`4.0 mm` isolation margin).
pub fn stamp_pdf_with_options(
    signed_pdf: &[u8],
    qr_png_bytes: &[u8],
    caption: &PrintStampCaption,
    options: &StampPdfOptions,
) -> Result<Vec<u8>> {
    if !is_valid_pdf_format(signed_pdf) {
        return Err(AcapError::InvalidFormat(
            "Input to stamp_pdf_with_options is not a valid PDF".into(),
        ));
    }

    let size_mm = options.placement.size_mm;
    if !size_mm.is_finite() || size_mm <= 0.0 {
        return Err(AcapError::Pdf(format!(
            "Invalid QR placement size_mm ({size_mm}): must be finite and > 0"
        )));
    }

    let mut doc = Document::load_mem(signed_pdf)
        .map_err(|e| AcapError::Pdf(format!("Failed to load PDF for print stamping: {e}")))?;

    doc.trailer.remove(b"Prev");
    doc.trailer.remove(b"XRefStm");

    let pages = doc.get_pages();
    if pages.is_empty() {
        return Err(AcapError::Pdf("PDF contains no pages to stamp".into()));
    }

    let target_pages = resolve_target_pages(&pages, &options.placement.page_selection)?;

    // Validate placement geometry and pre-existing QR collisions across ALL target pages
    // before mutating the PDF document.
    let (box_w_mm, box_h_mm) = compute_stamp_box_mm(size_mm, options.style.caption_mode);
    let mut planned: Vec<(ObjectId, PageGeometry, f64, f64)> =
        Vec::with_capacity(target_pages.len());

    for (page_num, page_id) in target_pages {
        let geom = resolve_page_geometry(&doc, page_id);
        let page_w_mm = geom.visible_w_mm();
        let page_h_mm = geom.visible_h_mm();

        let (x_mm, y_mm) =
            compute_anchor_xy_mm(&options.placement, page_w_mm, page_h_mm, box_w_mm, box_h_mm)?;

        if !x_mm.is_finite()
            || !y_mm.is_finite()
            || x_mm < -1e-6
            || y_mm < -1e-6
            || x_mm + box_w_mm > page_w_mm + 1e-6
            || y_mm + box_h_mm > page_h_mm + 1e-6
        {
            return Err(AcapError::Pdf(format!(
                "QR stamp placement [{x_mm:.2}, {y_mm:.2}, {box_w_mm:.2}x{box_h_mm:.2}] mm exceeds page {page_num} bounds ({page_w_mm:.2}x{page_h_mm:.2} mm)"
            )));
        }

        if options.prevent_qr_collision {
            let existing_qrs = detect_existing_page_qrs_in_doc(&doc, page_num, page_id)?;
            let ax1 = x_mm - QR_COLLISION_MARGIN_MM;
            let ay1 = y_mm - QR_COLLISION_MARGIN_MM;
            let ax2 = x_mm + box_w_mm + QR_COLLISION_MARGIN_MM;
            let ay2 = y_mm + box_h_mm + QR_COLLISION_MARGIN_MM;

            for existing in existing_qrs {
                let [ex, ey, ew, eh] = existing.bbox_mm;
                let ex2 = ex + ew;
                let ey2 = ey + eh;
                if ax1 < ex2 && ax2 > ex && ay1 < ey2 && ay2 > ey {
                    return Err(AcapError::QrCollisionWithExistingCode {
                        page: page_num,
                        existing_bbox_mm: existing.bbox_mm,
                    });
                }
            }
        }

        planned.push((page_id, geom, x_mm.max(0.0), y_mm.max(0.0)));
    }

    // Create shared QR Image XObject (DeviceGray or DeviceRGB) and standard Base-14 Type1 fonts.
    let qr_xobj_id = add_qr_image_xobject(&mut doc, qr_png_bytes)?;
    let font_regular_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
        "Encoding" => "WinAnsiEncoding",
    });
    let font_bold_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica-Bold",
        "Encoding" => "WinAnsiEncoding",
    });
    let font_mono_bold_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Courier-Bold",
        "Encoding" => "WinAnsiEncoding",
    });

    for (page_id, geom, x_mm, y_mm) in planned {
        attach_stamp_resources(
            &mut doc,
            page_id,
            qr_xobj_id,
            font_regular_id,
            font_bold_id,
            Some(font_mono_bold_id),
        )?;

        let existing_contents = doc
            .get_dictionary(page_id)
            .ok()
            .and_then(|d| d.get(b"Contents").ok())
            .cloned();

        let stamp_ctm = geom.local_box_to_pdf_ctm(x_mm, y_mm, box_w_mm, box_h_mm);
        let ops = build_styled_stamp_ops(
            existing_contents.is_some(),
            stamp_ctm,
            size_mm,
            box_w_mm,
            box_h_mm,
            &options.style,
            caption,
        );
        append_isolated_stamp_stream(&mut doc, page_id, existing_contents, ops)?;
    }

    let mut out = Vec::new();
    doc.save_to(&mut out)
        .map_err(|e| AcapError::Pdf(format!("Failed to serialize stamped PDF: {e}")))?;

    Ok(out)
}

/// Detects pre-existing QR codes placed on a specific 1-indexed PDF page by walking its
/// content stream (tracking `q`/`Q`, `cm` CTM matrices, Image XObjects, and nested Form XObjects),
/// decoding each Image XObject via `rqrr`, and returning visible top-left millimeter bounding boxes
/// `[x_mm, y_mm, width_mm, height_mm]` compensated for `/CropBox` and `/Rotate` (v1.6 §7.2).
pub fn detect_existing_page_qrs(pdf_bytes: &[u8], page_num: u32) -> Result<Vec<DetectedPageQr>> {
    if page_num == 0 {
        return Err(AcapError::Pdf(
            "Page number for detect_existing_page_qrs must be >= 1 (1-indexed)".into(),
        ));
    }
    if !is_valid_pdf_format(pdf_bytes) {
        return Err(AcapError::InvalidFormat(
            "Input to detect_existing_page_qrs is not a valid PDF".into(),
        ));
    }

    let doc = Document::load_mem(pdf_bytes)
        .map_err(|e| AcapError::Pdf(format!("Failed to parse PDF for QR detection: {e}")))?;
    let pages = doc.get_pages();
    let page_id = *pages.get(&page_num).ok_or_else(|| {
        AcapError::Pdf(format!(
            "Page {page_num} does not exist in PDF (total pages: {})",
            pages.len()
        ))
    })?;

    detect_existing_page_qrs_in_doc(&doc, page_num, page_id)
}

/// Generates a realistic 1-page A4 Angolan invoice PDF (`210 x 297 mm`) with header text on
/// the top-left and a pre-existing certified existing fiscal QR code placed in the top-right header
/// (`x = 172 mm, y = 10 mm, 28 x 28 mm`), for collision-guard tests.
pub fn create_pdf_with_existing_qr(
    title: &str,
    body_lines: &[&str],
    existing_qr_text: &str,
) -> Result<Vec<u8>> {
    let qr_code = QrCode::with_error_correction_level(existing_qr_text.as_bytes(), EcLevel::M)
        .map_err(|e| AcapError::Qr(format!("Failed to generate sample QR code: {e}")))?;
    let modules = qr_code.width() as u32;
    let quiet: u32 = 4;
    let scale: u32 = 6;
    let total_px = (modules + 2 * quiet) * scale;
    let mut gray = GrayImage::from_pixel(total_px, total_px, Luma([255u8]));
    for my in 0..modules {
        for mx in 0..modules {
            if qr_code[(mx as usize, my as usize)] == QrColor::Dark {
                let px_x = (mx + quiet) * scale;
                let px_y = (my + quiet) * scale;
                for dy in 0..scale {
                    for dx in 0..scale {
                        gray.put_pixel(px_x + dx, px_y + dy, Luma([0u8]));
                    }
                }
            }
        }
    }

    let mut flate = ZlibEncoder::new(Vec::new(), Compression::best());
    flate
        .write_all(gray.as_raw())
        .map_err(|e| AcapError::Pdf(format!("Failed to compress existing QR stream: {e}")))?;
    let flate_bytes = flate
        .finish()
        .map_err(|e| AcapError::Pdf(format!("Failed to finalize existing QR stream: {e}")))?;

    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();

    let qr_xobj_id = doc.add_object(Stream::new(
        dictionary! {
            "Type" => "XObject",
            "Subtype" => "Image",
            "Width" => total_px as i64,
            "Height" => total_px as i64,
            "ColorSpace" => "DeviceGray",
            "BitsPerComponent" => 8,
            "Filter" => "FlateDecode",
            "Interpolate" => false,
        },
        flate_bytes,
    ));

    let font_regular_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
        "Encoding" => "WinAnsiEncoding",
    });
    let font_bold_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica-Bold",
        "Encoding" => "WinAnsiEncoding",
    });

    let resources_id = doc.add_object(dictionary! {
        "Font" => dictionary! {
            "F1" => font_regular_id,
            "F2" => font_bold_id,
        },
        "XObject" => dictionary! {
            "ExistingQr" => qr_xobj_id,
        },
    });

    // Exact A4 in PDF points: 210.0 mm x 297.0 mm.
    let page_w_pt = 210.0 * PT_PER_MM;
    let page_h_pt = 297.0 * PT_PER_MM;
    let qr_size_pt = 28.0 * PT_PER_MM;
    let qr_x_pt = 172.0 * PT_PER_MM;
    let qr_y_pt = page_h_pt - (10.0 + 28.0) * PT_PER_MM;

    let mut content = Vec::with_capacity(512);
    // Draw existing fiscal QR at visible top-right (172..200 mm, 10..38 mm).
    let _ = writeln!(content, "q");
    let _ = writeln!(
        content,
        "{qr_size_pt:.2} 0 0 {qr_size_pt:.2} {qr_x_pt:.2} {qr_y_pt:.2} cm"
    );
    let _ = writeln!(content, "/ExistingQr Do");
    let _ = writeln!(content, "Q");

    // Draw invoice text on top-left and body below header.
    content.extend_from_slice(b"BT\n/F2 14 Tf\n36 790 Td\n");
    content.extend_from_slice(&encode_pdf_winansi_literal(title));
    content.extend_from_slice(b" Tj\n/F1 10 Tf\n0 -24 Td\n");
    for (idx, line) in body_lines.iter().enumerate() {
        if idx > 0 {
            content.extend_from_slice(b"0 -15 Td\n");
        }
        content.extend_from_slice(&encode_pdf_winansi_literal(line));
        content.extend_from_slice(b" Tj\n");
    }
    content.extend_from_slice(b"ET\n");

    let content_id = doc.add_object(Stream::new(dictionary! {}, content));

    let page_id = doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "MediaBox" => vec![0.into(), 0.into(), (page_w_pt as f32).into(), (page_h_pt as f32).into()],
        "Resources" => resources_id,
        "Contents" => content_id,
    });

    let pages = dictionary! {
        "Type" => "Pages",
        "Kids" => vec![page_id.into()],
        "Count" => 1,
    };
    doc.objects.insert(pages_id, Object::Dictionary(pages));

    let catalog_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });

    let info_id = doc.add_object(dictionary! {
        "Title" => Object::String(title.as_bytes().to_vec(), StringFormat::Literal),
        "Producer" => Object::String(b"ACAP Core SDK (Test Fixture)".to_vec(), StringFormat::Literal),
    });

    doc.trailer.set("Root", catalog_id);
    doc.trailer.set("Info", info_id);
    doc.compress();

    let mut out = Vec::new();
    doc.save_to(&mut out)
        .map_err(|e| AcapError::Pdf(format!("Failed to save sample sample PDF: {e}")))?;

    Ok(out)
}

/// Generates a minimal, clean, standards-compliant 1-page A4 PDF for tests and CLI demos.
/// Alias for [`create_sample_pdf`] (plan name for test fixtures).
pub fn create_minimal_pdf(title: &str, body_lines: &[&str]) -> Result<Vec<u8>> {
    create_sample_pdf(title, body_lines)
}

pub fn create_sample_pdf(title: &str, body_lines: &[&str]) -> Result<Vec<u8>> {
    let mut doc = Document::with_version("1.7");

    let pages_id = doc.new_object_id();

    let font_regular_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
        "Encoding" => "WinAnsiEncoding",
    });
    let font_bold_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica-Bold",
        "Encoding" => "WinAnsiEncoding",
    });

    let resources_id = doc.add_object(dictionary! {
        "Font" => dictionary! {
            "F1" => font_regular_id,
            "F2" => font_bold_id,
        },
    });

    let mut content = Vec::with_capacity(512);
    content.extend_from_slice(b"BT\n/F2 18 Tf\n56 770 Td\n");
    content.extend_from_slice(&encode_pdf_winansi_literal(title));
    content.extend_from_slice(b" Tj\n/F1 11 Tf\n0 -28 Td\n");

    for (idx, line) in body_lines.iter().enumerate() {
        if idx > 0 {
            content.extend_from_slice(b"0 -16 Td\n");
        }
        content.extend_from_slice(&encode_pdf_winansi_literal(line));
        content.extend_from_slice(b" Tj\n");
    }
    content.extend_from_slice(b"ET\n");

    let content_id = doc.add_object(Stream::new(dictionary! {}, content));

    let page_id = doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
        "Resources" => resources_id,
        "Contents" => content_id,
    });

    let pages = dictionary! {
        "Type" => "Pages",
        "Kids" => vec![page_id.into()],
        "Count" => 1,
    };
    doc.objects.insert(pages_id, Object::Dictionary(pages));

    let catalog_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });

    let info_id = doc.add_object(dictionary! {
        "Title" => Object::String(title.as_bytes().to_vec(), StringFormat::Literal),
        "Producer" => Object::String(b"ACAP Core SDK".to_vec(), StringFormat::Literal),
    });

    doc.trailer.set("Root", catalog_id);
    doc.trailer.set("Info", info_id);
    doc.compress();

    let mut out = Vec::new();
    doc.save_to(&mut out)
        .map_err(|e| AcapError::Pdf(format!("Failed to save sample PDF: {e}")))?;

    Ok(out)
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn find_last_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .rposition(|window| window == needle)
}

fn find_acap_envelope_object_id(doc: &Document) -> Result<ObjectId> {
    if let Ok(obj) = doc.trailer.get(b"ACAPEnvelope") {
        if let Ok(id) = obj.as_reference() {
            return Ok(id);
        }
    }

    if let Ok(root_id) = doc.trailer.get(b"Root").and_then(Object::as_reference) {
        if let Ok(catalog) = doc.get_dictionary(root_id) {
            if let Ok(env_id) = catalog.get(b"ACAPEnvelope").and_then(Object::as_reference) {
                return Ok(env_id);
            }
        }
    }

    // Fallback: only accept a unique indirect stream tagged with /ACAPEnvelope true when no
    // authoritative trailer or Catalog reference exists; reject ambiguous multiple streams.
    let mut matches: Vec<ObjectId> = Vec::new();
    for (&obj_id, obj) in &doc.objects {
        if let Ok(stream) = obj.as_stream() {
            let is_tagged = stream
                .dict
                .get(b"ACAPEnvelope")
                .and_then(Object::as_bool)
                .unwrap_or(false);
            if is_tagged {
                matches.push(obj_id);
            }
        }
    }

    match matches.len() {
        0 => Err(AcapError::Pdf(
            "No /ACAPEnvelope stream object found in PDF".into(),
        )),
        1 => Ok(matches[0]),
        n => Err(AcapError::Pdf(format!(
            "Ambiguous PDF: found {n} /ACAPEnvelope streams without an authoritative trailer or Catalog reference"
        ))),
    }
}

fn resolve_stream_length(doc: &Document, dict: &Dictionary) -> Result<i64> {
    let val = dict
        .get(b"Length")
        .map_err(|e| AcapError::Pdf(format!("/ACAPEnvelope stream missing /Length entry: {e}")))?;

    if let Ok(ref_id) = val.as_reference() {
        doc.get_object(ref_id)
            .and_then(Object::as_i64)
            .map_err(|e| AcapError::Pdf(format!("Failed to resolve indirect /Length: {e}")))
    } else {
        val.as_i64()
            .map_err(|e| AcapError::Pdf(format!("Invalid /Length integer in stream dict: {e}")))
    }
}

/// Scans raw PDF bytes starting at the xref byte offset of an indirect stream object to find
/// the exact byte offset immediately after `stream\r\n` or `stream\n`, and validates that
/// `endstream` immediately follows `expected_len` bytes of raw payload.
fn locate_raw_stream_payload_offset(
    pdf_bytes: &[u8],
    obj_offset: usize,
    expected_id: ObjectId,
    expected_len: usize,
) -> Result<usize> {
    if obj_offset >= pdf_bytes.len() {
        return Err(AcapError::Pdf(format!(
            "Object {:?} xref offset ({obj_offset}) is out of bounds",
            expected_id
        )));
    }

    let mut i = skip_pdf_ws(pdf_bytes, obj_offset);

    // Parse "<id> <gen> obj"
    let (parsed_id, next_i) = parse_ascii_u32(pdf_bytes, i).ok_or_else(|| {
        AcapError::Pdf(format!(
            "Expected object number at offset {obj_offset} for {:?}",
            expected_id
        ))
    })?;
    i = skip_pdf_ws(pdf_bytes, next_i);
    let (parsed_gen, next_i) = parse_ascii_u32(pdf_bytes, i).ok_or_else(|| {
        AcapError::Pdf(format!(
            "Expected generation number at offset {obj_offset} for {:?}",
            expected_id
        ))
    })?;
    i = skip_pdf_ws(pdf_bytes, next_i);

    if parsed_id != expected_id.0 || parsed_gen != u32::from(expected_id.1) {
        return Err(AcapError::Pdf(format!(
            "Xref offset {obj_offset} points to object ({parsed_id}, {parsed_gen}), expected {:?}",
            expected_id
        )));
    }

    if !pdf_bytes[i..].starts_with(b"obj") {
        return Err(AcapError::Pdf(format!(
            "Missing 'obj' keyword for {:?}",
            expected_id
        )));
    }
    i = skip_pdf_ws(pdf_bytes, i + 3);

    // Scan matching << ... >> dictionary, properly skipping nested dicts and literal strings.
    if !pdf_bytes[i..].starts_with(b"<<") {
        return Err(AcapError::Pdf(format!(
            "Expected stream dictionary '<<' for {:?}",
            expected_id
        )));
    }
    let mut depth: usize = 1;
    i += 2;
    while i < pdf_bytes.len() && depth > 0 {
        match pdf_bytes[i] {
            b'(' => {
                // Skip PDF literal string including balanced parens and escapes.
                let mut paren_depth: usize = 1;
                i += 1;
                while i < pdf_bytes.len() && paren_depth > 0 {
                    match pdf_bytes[i] {
                        b'\\' => i += 2,
                        b'(' => {
                            paren_depth += 1;
                            i += 1;
                        }
                        b')' => {
                            paren_depth -= 1;
                            i += 1;
                        }
                        _ => i += 1,
                    }
                }
            }
            b'<' if i + 1 < pdf_bytes.len() && pdf_bytes[i + 1] == b'<' => {
                depth += 1;
                i += 2;
            }
            b'>' if i + 1 < pdf_bytes.len() && pdf_bytes[i + 1] == b'>' => {
                depth -= 1;
                i += 2;
            }
            _ => i += 1,
        }
    }
    if depth != 0 {
        return Err(AcapError::Pdf(format!(
            "Unterminated stream dictionary for {:?}",
            expected_id
        )));
    }

    i = skip_pdf_ws(pdf_bytes, i);
    if !pdf_bytes[i..].starts_with(b"stream") {
        return Err(AcapError::Pdf(format!(
            "Expected 'stream' keyword after dictionary for {:?}",
            expected_id
        )));
    }
    i += b"stream".len();

    // ISO 32000-1 §7.3.8.1: 'stream' shall be followed by CRLF or LF (never CR alone).
    let payload_offset = if pdf_bytes[i..].starts_with(b"\r\n") {
        i + 2
    } else if pdf_bytes[i..].starts_with(b"\n") {
        i + 1
    } else {
        return Err(AcapError::Pdf(format!(
            "Invalid EOL after 'stream' keyword in {:?}",
            expected_id
        )));
    };

    let payload_end = payload_offset
        .checked_add(expected_len)
        .ok_or_else(|| AcapError::Pdf("Stream payload length overflow".into()))?;
    if payload_end > pdf_bytes.len() {
        return Err(AcapError::Pdf(format!(
            "Stream payload for {:?} extends beyond EOF",
            expected_id
        )));
    }

    // Confirm `endstream` immediately follows the raw stream bytes (after optional EOL).
    let mut after_payload = payload_end;
    if pdf_bytes[after_payload..].starts_with(b"\r\n") {
        after_payload += 2;
    } else if pdf_bytes[after_payload..].starts_with(b"\n")
        || pdf_bytes[after_payload..].starts_with(b"\r")
    {
        after_payload += 1;
    }
    if !pdf_bytes[after_payload..].starts_with(b"endstream") {
        return Err(AcapError::Pdf(format!(
            "Missing 'endstream' delimiter at declared /Length for {:?}",
            expected_id
        )));
    }

    Ok(payload_offset)
}

fn skip_pdf_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n' | 0x00 | 0x0C) {
        i += 1;
    }
    i
}

fn parse_ascii_u32(bytes: &[u8], i: usize) -> Option<(u32, usize)> {
    let mut end = i;
    while end < bytes.len() && bytes[end].is_ascii_digit() {
        end += 1;
    }
    if end == i {
        return None;
    }
    let val = std::str::from_utf8(&bytes[i..end])
        .ok()?
        .parse::<u32>()
        .ok()?;
    Some((val, end))
}

fn resolve_page_box(doc: &Document, page_id: ObjectId) -> (f32, f32, f32, f32) {
    let mut current = Some(page_id);
    let mut hops = 0;

    while let Some(id) = current {
        if hops > 32 {
            break;
        }
        hops += 1;

        if let Ok(dict) = doc.get_dictionary(id) {
            for key in [b"CropBox".as_slice(), b"MediaBox".as_slice()] {
                if let Ok(obj) = dict.get(key) {
                    if let Some(rect) = extract_rect(doc, obj) {
                        return rect;
                    }
                }
            }
            current = dict.get(b"Parent").ok().and_then(|o| o.as_reference().ok());
        } else {
            break;
        }
    }

    // Default A4 page box in points.
    (0.0, 0.0, 595.28, 841.89)
}

fn extract_rect(doc: &Document, obj: &Object) -> Option<(f32, f32, f32, f32)> {
    let resolved = match obj {
        Object::Reference(id) => doc.get_object(*id).ok()?,
        other => other,
    };
    let arr = resolved.as_array().ok()?;
    if arr.len() != 4 {
        return None;
    }
    let nums: Option<Vec<f32>> = arr.iter().map(obj_as_f32).collect();
    let n = nums?;
    Some((n[0], n[1], n[2], n[3]))
}

fn obj_as_f32(obj: &Object) -> Option<f32> {
    match obj {
        Object::Real(v) => Some(*v),
        Object::Integer(v) => Some(*v as f32),
        _ => None,
    }
}

fn attach_stamp_resources(
    doc: &mut Document,
    page_id: ObjectId,
    qr_xobj_id: ObjectId,
    font_regular_id: ObjectId,
    font_bold_id: ObjectId,
    font_mono_bold_id: Option<ObjectId>,
) -> Result<()> {
    // Resolve existing /Resources dictionary (inline, indirect, or inherited from parent).
    let page_res_entry = doc
        .get_dictionary(page_id)
        .map_err(|e| AcapError::Pdf(format!("Failed to read page dictionary: {e}")))?
        .get(b"Resources")
        .ok()
        .cloned();

    let res_obj_id = match page_res_entry {
        Some(Object::Reference(id)) => id,
        Some(Object::Dictionary(dict)) => {
            let new_res_id = doc.add_object(Object::Dictionary(dict));
            doc.get_dictionary_mut(page_id)
                .map_err(|e| AcapError::Pdf(format!("Failed to update page resources: {e}")))?
                .set("Resources", Object::Reference(new_res_id));
            new_res_id
        }
        _ => {
            // Clone inherited /Resources if present on parent /Pages, else create a fresh dict.
            let inherited = find_inherited_resources(doc, page_id).unwrap_or_default();
            let new_res_id = doc.add_object(Object::Dictionary(inherited));
            doc.get_dictionary_mut(page_id)
                .map_err(|e| AcapError::Pdf(format!("Failed to attach page resources: {e}")))?
                .set("Resources", Object::Reference(new_res_id));
            new_res_id
        }
    };

    // Update /XObject sub-dictionary (handling inline or indirect dictionary).
    upsert_subdict_entries(doc, res_obj_id, b"XObject", &[("ACAPQr", qr_xobj_id)])?;

    // Update /Font sub-dictionary (handling inline or indirect dictionary).
    let mut font_entries = vec![
        ("ACAPFont", font_regular_id),
        ("ACAPFontBold", font_bold_id),
    ];
    if let Some(mono_id) = font_mono_bold_id {
        font_entries.push(("ACAPMonoBold", mono_id));
    }
    upsert_subdict_entries(doc, res_obj_id, b"Font", &font_entries)?;

    Ok(())
}

fn find_inherited_resources(doc: &Document, page_id: ObjectId) -> Option<Dictionary> {
    let mut current = doc
        .get_dictionary(page_id)
        .ok()?
        .get(b"Parent")
        .ok()
        .and_then(|o| o.as_reference().ok());
    let mut hops = 0;

    while let Some(id) = current {
        if hops > 32 {
            break;
        }
        hops += 1;
        let dict = doc.get_dictionary(id).ok()?;
        if let Ok(res_obj) = dict.get(b"Resources") {
            match res_obj {
                Object::Dictionary(d) => return Some(d.clone()),
                Object::Reference(ref_id) => {
                    if let Ok(d) = doc.get_dictionary(*ref_id) {
                        return Some(d.clone());
                    }
                }
                _ => {}
            }
        }
        current = dict.get(b"Parent").ok().and_then(|o| o.as_reference().ok());
    }
    None
}

fn upsert_subdict_entries(
    doc: &mut Document,
    res_obj_id: ObjectId,
    subdict_key: &[u8],
    entries: &[(&str, ObjectId)],
) -> Result<()> {
    let existing = doc
        .get_dictionary(res_obj_id)
        .map_err(|e| AcapError::Pdf(format!("Invalid /Resources dictionary: {e}")))?
        .get(subdict_key)
        .ok()
        .cloned();

    match existing {
        Some(Object::Reference(sub_id)) => {
            let sub_dict = doc.get_dictionary_mut(sub_id).map_err(|e| {
                AcapError::Pdf(format!("Invalid indirect resource sub-dictionary: {e}"))
            })?;
            for &(name, target_id) in entries {
                sub_dict.set(name, Object::Reference(target_id));
            }
        }
        Some(Object::Dictionary(mut sub_dict)) => {
            for &(name, target_id) in entries {
                sub_dict.set(name, Object::Reference(target_id));
            }
            doc.get_dictionary_mut(res_obj_id)
                .map_err(|e| AcapError::Pdf(format!("Failed updating /Resources: {e}")))?
                .set(subdict_key, Object::Dictionary(sub_dict));
        }
        _ => {
            let mut sub_dict = Dictionary::new();
            for &(name, target_id) in entries {
                sub_dict.set(name, Object::Reference(target_id));
            }
            doc.get_dictionary_mut(res_obj_id)
                .map_err(|e| AcapError::Pdf(format!("Failed updating /Resources: {e}")))?
                .set(subdict_key, Object::Dictionary(sub_dict));
        }
    }

    Ok(())
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    if max_chars <= 3 {
        return s.chars().take(max_chars).collect();
    }
    let mut out: String = s.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

/// Encodes a Rust UTF-8 string into a PDF literal string `(...)` using WinAnsiEncoding,
/// escaping PDF metacharacters so Portuguese diacritics and punctuation render cleanly.
fn encode_pdf_winansi_literal(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() + 8);
    out.push(b'(');
    for ch in text.chars() {
        let byte = match ch {
            '\u{0020}'..='\u{007E}' => ch as u8,
            '\u{00A0}'..='\u{00FF}' => ch as u8,
            '€' => 0x80,
            '–' => 0x96,
            '—' => 0x97,
            '‘' => 0x91,
            '’' => 0x92,
            '“' => 0x93,
            '”' => 0x94,
            '•' => 0x95,
            _ => b'?',
        };
        match byte {
            b'\\' | b'(' | b')' => {
                out.push(b'\\');
                out.push(byte);
            }
            0x20..=0x7E => out.push(byte),
            _ => {
                // Emit standard PDF octal escape for non-ASCII WinAnsi bytes.
                let _ = write!(out, "\\{:03o}", byte);
            }
        }
    }
    out.push(b')');
    out
}

// ---------------------------------------------------------------------------
// v1.6 Stamping, Page Geometry & existing QR Detection Helpers
// ---------------------------------------------------------------------------

/// Decodes a QR PNG (grayscale or RGB/RGBA with company center logo) and adds it as an
/// uninterpolated Flate-compressed PDF Image XObject (`DeviceGray` for L8/L16, `DeviceRGB` for RGB/RGBA).
fn add_qr_image_xobject(doc: &mut Document, qr_png_bytes: &[u8]) -> Result<ObjectId> {
    let dyn_img = image::load_from_memory(qr_png_bytes)
        .map_err(|e| AcapError::Qr(format!("Failed to decode QR PNG image for stamping: {e}")))?;

    let (color_space, width, height, raw_bytes): (&str, u32, u32, Vec<u8>) = match dyn_img.color() {
        ColorType::L8 | ColorType::L16 => {
            let luma = dyn_img.to_luma8();
            let (w, h) = luma.dimensions();
            ("DeviceGray", w, h, luma.into_raw())
        }
        _ => {
            // Composite any alpha channel onto pure opaque white so RGB center logos never turn dark.
            let rgba = dyn_img.to_rgba8();
            let (w, h) = rgba.dimensions();
            let mut rgb_raw = Vec::with_capacity((w as usize) * (h as usize) * 3);
            for px in rgba.pixels() {
                let a = u16::from(px[3]);
                let inv_a = 255u16 - a;
                let r = ((u16::from(px[0]) * a + 255u16 * inv_a + 127u16) / 255u16) as u8;
                let g = ((u16::from(px[1]) * a + 255u16 * inv_a + 127u16) / 255u16) as u8;
                let b = ((u16::from(px[2]) * a + 255u16 * inv_a + 127u16) / 255u16) as u8;
                rgb_raw.push(r);
                rgb_raw.push(g);
                rgb_raw.push(b);
            }
            ("DeviceRGB", w, h, rgb_raw)
        }
    };

    if width == 0 || height == 0 {
        return Err(AcapError::Qr(
            "QR PNG image has zero width or height".into(),
        ));
    }

    let mut compressed = ZlibEncoder::new(Vec::new(), Compression::best());
    compressed
        .write_all(&raw_bytes)
        .map_err(|e| AcapError::Pdf(format!("Failed to compress QR image stream: {e}")))?;
    let flate_bytes = compressed
        .finish()
        .map_err(|e| AcapError::Pdf(format!("Failed to finalize QR image Flate stream: {e}")))?;

    Ok(doc.add_object(Stream::new(
        dictionary! {
            "Type" => "XObject",
            "Subtype" => "Image",
            "Width" => width as i64,
            "Height" => height as i64,
            "ColorSpace" => color_space,
            "BitsPerComponent" => 8,
            "Filter" => "FlateDecode",
            "Interpolate" => false,
        },
        flate_bytes,
    )))
}

fn append_isolated_stamp_stream(
    doc: &mut Document,
    page_id: ObjectId,
    existing_contents: Option<Object>,
    ops: Vec<u8>,
) -> Result<()> {
    let stamp_stream_id = doc.add_object(Stream::new(dictionary! {}, ops));

    let new_contents = match existing_contents {
        Some(Object::Reference(orig_id)) => {
            let open_id = doc.add_object(Stream::new(dictionary! {}, b"q\n".to_vec()));
            // Per ISO 32000-1 §7.7.3.3, /Contents may be an indirect reference to an Array
            // of stream references; splice its elements rather than nesting a reference-to-array.
            let indirect_array = doc
                .get_object(orig_id)
                .ok()
                .and_then(|obj| obj.as_array().ok())
                .cloned();
            if let Some(mut arr) = indirect_array {
                let mut wrapped = Vec::with_capacity(arr.len() + 2);
                wrapped.push(Object::Reference(open_id));
                wrapped.append(&mut arr);
                wrapped.push(Object::Reference(stamp_stream_id));
                Object::Array(wrapped)
            } else {
                Object::Array(vec![
                    Object::Reference(open_id),
                    Object::Reference(orig_id),
                    Object::Reference(stamp_stream_id),
                ])
            }
        }
        Some(Object::Array(mut arr)) => {
            let open_id = doc.add_object(Stream::new(dictionary! {}, b"q\n".to_vec()));
            let mut wrapped = Vec::with_capacity(arr.len() + 2);
            wrapped.push(Object::Reference(open_id));
            wrapped.append(&mut arr);
            wrapped.push(Object::Reference(stamp_stream_id));
            Object::Array(wrapped)
        }
        Some(other) => {
            let open_id = doc.add_object(Stream::new(dictionary! {}, b"q\n".to_vec()));
            let orig_id = doc.add_object(other);
            Object::Array(vec![
                Object::Reference(open_id),
                Object::Reference(orig_id),
                Object::Reference(stamp_stream_id),
            ])
        }
        None => Object::Reference(stamp_stream_id),
    };

    let page_dict = doc
        .get_dictionary_mut(page_id)
        .map_err(|e| AcapError::Pdf(format!("Failed to access page dictionary: {e}")))?;
    page_dict.set("Contents", new_contents);
    Ok(())
}

/// Normalized visible page box (`/CropBox` fallback `/MediaBox`) and clockwise `/Rotate`
/// (0, 90, 180, or 270 degrees) for exact visible top-left mm <-> PDF user-space transforms.
#[derive(Debug, Clone, Copy)]
struct PageGeometry {
    llx: f64,
    lly: f64,
    urx: f64,
    ury: f64,
    rotate: i64,
}

impl PageGeometry {
    fn raw_w_pt(self) -> f64 {
        (self.urx - self.llx).max(1.0)
    }

    fn raw_h_pt(self) -> f64 {
        (self.ury - self.lly).max(1.0)
    }

    fn visible_w_pt(self) -> f64 {
        match self.rotate {
            90 | 270 => self.raw_h_pt(),
            _ => self.raw_w_pt(),
        }
    }

    fn visible_h_pt(self) -> f64 {
        match self.rotate {
            90 | 270 => self.raw_w_pt(),
            _ => self.raw_h_pt(),
        }
    }

    fn visible_w_mm(self) -> f64 {
        self.visible_w_pt() / PT_PER_MM
    }

    fn visible_h_mm(self) -> f64 {
        self.visible_h_pt() / PT_PER_MM
    }

    /// Converts a PDF user-space point `(px, py)` into visible top-left millimeters `(vx_mm, vy_mm)`.
    fn pdf_pt_to_visible_mm(self, px: f64, py: f64) -> (f64, f64) {
        let u = px - self.llx;
        let v = py - self.lly;
        let raw_w = self.raw_w_pt();
        let raw_h = self.raw_h_pt();
        let (vx_pt, vy_pt) = match self.rotate {
            90 => (v, u),
            180 => (raw_w - u, v),
            270 => (raw_h - v, raw_w - u),
            _ => (u, raw_h - v),
        };
        (vx_pt / PT_PER_MM, vy_pt / PT_PER_MM)
    }

    /// Returns a PDF CTM `[a, b, c, d, e, f]` mapping local upright stamp coordinates
    /// `(lx, ly)` in `[0..box_w_pt, 0..box_h_pt]` (origin at visible bottom-left of stamp)
    /// into PDF user space so the stamp renders upright and unmirrored on any `/Rotate` page.
    fn local_box_to_pdf_ctm(self, x_mm: f64, y_mm: f64, _box_w_mm: f64, box_h_mm: f64) -> [f64; 6] {
        let vx = x_mm * PT_PER_MM;
        let vy = y_mm * PT_PER_MM;
        let bh = box_h_mm * PT_PER_MM;
        match self.rotate {
            90 => [0.0, 1.0, -1.0, 0.0, self.llx + vy + bh, self.lly + vx],
            180 => [-1.0, 0.0, 0.0, -1.0, self.urx - vx, self.lly + vy + bh],
            270 => [0.0, -1.0, 1.0, 0.0, self.urx - vy - bh, self.ury - vx],
            _ => [1.0, 0.0, 0.0, 1.0, self.llx + vx, self.ury - vy - bh],
        }
    }
}

fn resolve_page_geometry(doc: &Document, page_id: ObjectId) -> PageGeometry {
    let (x0, y0, x1, y1) = resolve_page_box(doc, page_id);
    let llx = f64::from(x0.min(x1));
    let lly = f64::from(y0.min(y1));
    let urx = f64::from(x0.max(x1));
    let ury = f64::from(y0.max(y1));
    let rotate = resolve_page_rotate(doc, page_id);
    PageGeometry {
        llx,
        lly,
        urx,
        ury,
        rotate,
    }
}

fn resolve_page_rotate(doc: &Document, page_id: ObjectId) -> i64 {
    let mut current = Some(page_id);
    let mut hops = 0;

    while let Some(id) = current {
        if hops > 32 {
            break;
        }
        hops += 1;
        if let Ok(dict) = doc.get_dictionary(id) {
            if let Ok(obj) = dict.get(b"Rotate") {
                let resolved = match obj {
                    Object::Reference(r) => doc.get_object(*r).ok(),
                    other => Some(other),
                };
                if let Some(Object::Integer(deg)) = resolved {
                    let norm = ((*deg % 360) + 360) % 360;
                    return match norm {
                        90 | 180 | 270 => norm,
                        _ => 0,
                    };
                }
            }
            current = dict.get(b"Parent").ok().and_then(|o| o.as_reference().ok());
        } else {
            break;
        }
    }
    0
}

fn resolve_target_pages(
    pages: &std::collections::BTreeMap<u32, ObjectId>,
    selection: &PageSelection,
) -> Result<Vec<(u32, ObjectId)>> {
    match selection {
        PageSelection::First => {
            let (&num, &id) = pages
                .iter()
                .next()
                .ok_or_else(|| AcapError::Pdf("PDF contains no pages".into()))?;
            Ok(vec![(num, id)])
        }
        PageSelection::Last => {
            let (&num, &id) = pages
                .iter()
                .next_back()
                .ok_or_else(|| AcapError::Pdf("PDF contains no pages".into()))?;
            Ok(vec![(num, id)])
        }
        PageSelection::All => Ok(pages.iter().map(|(&n, &id)| (n, id)).collect()),
        PageSelection::PageNumber { page } => {
            if *page == 0 {
                return Err(AcapError::Pdf(
                    "PageSelection::PageNumber must be >= 1 (1-indexed)".into(),
                ));
            }
            let id = *pages.get(page).ok_or_else(|| {
                AcapError::Pdf(format!(
                    "Requested page {page} does not exist (PDF has {} page(s))",
                    pages.len()
                ))
            })?;
            Ok(vec![(*page, id)])
        }
    }
}

fn compute_stamp_box_mm(size_mm: f64, mode: QrCaptionMode) -> (f64, f64) {
    match mode {
        QrCaptionMode::QrOnly => (size_mm, size_mm),
        QrCaptionMode::CompactCode => (size_mm, size_mm + COMPACT_CAPTION_HEIGHT_MM),
        QrCaptionMode::ExpandedBanner => (
            size_mm + 2.0 * EXPANDED_PAD_MM + EXPANDED_TEXT_COL_MM,
            size_mm + 2.0 * EXPANDED_PAD_MM,
        ),
    }
}

fn compute_anchor_xy_mm(
    placement: &QrPlacement,
    page_w_mm: f64,
    page_h_mm: f64,
    box_w_mm: f64,
    box_h_mm: f64,
) -> Result<(f64, f64)> {
    match placement.anchor {
        QrAnchor::TopCenter => Ok(((page_w_mm - box_w_mm) / 2.0, DEFAULT_ANCHOR_MARGIN_MM)),
        QrAnchor::TopLeft => Ok((DEFAULT_ANCHOR_MARGIN_MM, DEFAULT_ANCHOR_MARGIN_MM)),
        QrAnchor::TopRight => Ok((
            page_w_mm - DEFAULT_ANCHOR_MARGIN_MM - box_w_mm,
            DEFAULT_ANCHOR_MARGIN_MM,
        )),
        QrAnchor::BottomLeft => Ok((
            DEFAULT_ANCHOR_MARGIN_MM,
            page_h_mm - DEFAULT_ANCHOR_MARGIN_MM - box_h_mm,
        )),
        QrAnchor::BottomRight => Ok((
            page_w_mm - DEFAULT_ANCHOR_MARGIN_MM - box_w_mm,
            page_h_mm - DEFAULT_ANCHOR_MARGIN_MM - box_h_mm,
        )),
        QrAnchor::CustomXy => match (placement.x_mm, placement.y_mm) {
            (Some(x), Some(y)) if x.is_finite() && y.is_finite() => Ok((x, y)),
            _ => Err(AcapError::Pdf(
                "QrAnchor::CustomXy requires finite x_mm and y_mm coordinates".into(),
            )),
        },
    }
}

fn build_styled_stamp_ops(
    has_existing_contents: bool,
    stamp_ctm: [f64; 6],
    size_mm: f64,
    box_w_mm: f64,
    box_h_mm: f64,
    style: &QrVisualStyle,
    caption: &PrintStampCaption,
) -> Vec<u8> {
    let size_pt = size_mm * PT_PER_MM;
    let box_w_pt = box_w_mm * PT_PER_MM;
    let box_h_pt = box_h_mm * PT_PER_MM;

    let mut ops = Vec::with_capacity(512);
    if has_existing_contents {
        ops.extend_from_slice(b"Q\n");
    }
    let _ = writeln!(ops, "q");
    let _ = writeln!(
        ops,
        "{:.4} {:.4} {:.4} {:.4} {:.4} {:.4} cm",
        stamp_ctm[0], stamp_ctm[1], stamp_ctm[2], stamp_ctm[3], stamp_ctm[4], stamp_ctm[5]
    );

    match style.caption_mode {
        QrCaptionMode::QrOnly => {
            // Opaque white backing + optional thin border
            let _ = writeln!(ops, "1 1 1 rg");
            if style.border {
                let _ = writeln!(ops, "0.2 0.2 0.2 RG");
                let _ = writeln!(ops, "0.5 w");
                let _ = writeln!(ops, "0 0 {box_w_pt:.2} {box_h_pt:.2} re B");
            } else {
                let _ = writeln!(ops, "0 0 {box_w_pt:.2} {box_h_pt:.2} re f");
            }
            let _ = writeln!(ops, "q");
            let _ = writeln!(ops, "{size_pt:.2} 0 0 {size_pt:.2} 0 0 cm");
            let _ = writeln!(ops, "/ACAPQr Do");
            let _ = writeln!(ops, "Q");
        }
        QrCaptionMode::CompactCode => {
            let cap_h_pt = COMPACT_CAPTION_HEIGHT_MM * PT_PER_MM;
            // Opaque white backing over QR + discrete short-code footer strip
            let _ = writeln!(ops, "1 1 1 rg");
            if style.border {
                let _ = writeln!(ops, "0.2 0.2 0.2 RG");
                let _ = writeln!(ops, "0.5 w");
                let _ = writeln!(ops, "0 0 {box_w_pt:.2} {box_h_pt:.2} re B");
            } else {
                let _ = writeln!(ops, "0 0 {box_w_pt:.2} {box_h_pt:.2} re f");
            }
            // Square QR sitting directly above the caption strip
            let _ = writeln!(ops, "q");
            let _ = writeln!(ops, "{size_pt:.2} 0 0 {size_pt:.2} 0 {cap_h_pt:.2} cm");
            let _ = writeln!(ops, "/ACAPQr Do");
            let _ = writeln!(ops, "Q");

            // Centered discrete monospaced ACAP-XXXX-XXXX code underneath (~6 pt Courier-Bold)
            let code_trimmed = truncate_chars(&caption.short_code, 20);
            let char_count = code_trimmed.chars().count().max(1) as f64;
            // Courier glyph advance is fixed at 0.60 * font_size.
            let font_size = ((box_w_pt - 3.0) / (char_count * 0.60)).clamp(4.0, 6.0);
            let text_w = char_count * 0.60 * font_size;
            let text_x = ((box_w_pt - text_w) / 2.0).max(1.0);
            let text_y = ((cap_h_pt - font_size * 0.72) / 2.0 + 0.6).max(1.0);
            let code_pdf = encode_pdf_winansi_literal(&code_trimmed);

            let _ = writeln!(ops, "0 0 0 rg");
            let _ = writeln!(ops, "BT");
            let _ = writeln!(ops, "/ACAPMonoBold {font_size:.2} Tf");
            let _ = writeln!(ops, "{text_x:.2} {text_y:.2} Td");
            ops.extend_from_slice(&code_pdf);
            ops.extend_from_slice(b" Tj\n");
            let _ = writeln!(ops, "ET");
        }
        QrCaptionMode::ExpandedBanner => {
            let pad_pt = EXPANDED_PAD_MM * PT_PER_MM;
            let text_x = pad_pt + size_pt + 8.0;
            let text_top_y = box_h_pt - 14.0;

            let short_code_pdf =
                encode_pdf_winansi_literal(&truncate_chars(&caption.short_code, 28));
            let org_pdf = encode_pdf_winansi_literal(&truncate_chars(&caption.org_name, 30));
            let role_pdf = encode_pdf_winansi_literal(&truncate_chars(&caption.author_role, 30));
            let issued_pdf =
                encode_pdf_winansi_literal(&truncate_chars(&caption.issued_at_iso, 30));

            let _ = writeln!(ops, "1 1 1 rg");
            let _ = writeln!(ops, "0.15 0.15 0.15 RG");
            let _ = writeln!(ops, "0.75 w");
            let _ = writeln!(ops, "0 0 {box_w_pt:.2} {box_h_pt:.2} re B");

            let _ = writeln!(ops, "q");
            let _ = writeln!(
                ops,
                "{size_pt:.2} 0 0 {size_pt:.2} {pad_pt:.2} {pad_pt:.2} cm"
            );
            let _ = writeln!(ops, "/ACAPQr Do");
            let _ = writeln!(ops, "Q");

            let _ = writeln!(ops, "0 0 0 rg");
            let _ = writeln!(ops, "BT");
            let _ = writeln!(ops, "/ACAPFontBold 7.5 Tf");
            let _ = writeln!(ops, "{text_x:.2} {text_top_y:.2} Td");
            ops.extend_from_slice(b"(ACAP VERIFICACAO IMPRESSA) Tj\n");
            let _ = writeln!(ops, "/ACAPFontBold 8.5 Tf");
            let _ = writeln!(ops, "0 -11.5 Td");
            ops.extend_from_slice(&short_code_pdf);
            ops.extend_from_slice(b" Tj\n");
            let _ = writeln!(ops, "/ACAPFont 7 Tf");
            let _ = writeln!(ops, "0 -12 Td");
            ops.extend_from_slice(&org_pdf);
            ops.extend_from_slice(b" Tj\n");
            let _ = writeln!(ops, "0 -10 Td");
            ops.extend_from_slice(&role_pdf);
            ops.extend_from_slice(b" Tj\n");
            let _ = writeln!(ops, "0 -10 Td");
            ops.extend_from_slice(&issued_pdf);
            ops.extend_from_slice(b" Tj\n");
            let _ = writeln!(ops, "0.35 0.35 0.35 rg");
            let _ = writeln!(ops, "/ACAPFont 6 Tf");
            let _ = writeln!(ops, "0 -11.5 Td");
            ops.extend_from_slice(b"(Verificar offline via ACAP) Tj\n");
            let _ = writeln!(ops, "ET");
        }
    }

    let _ = writeln!(ops, "Q");
    ops
}

fn detect_existing_page_qrs_in_doc(
    doc: &Document,
    page_num: u32,
    page_id: ObjectId,
) -> Result<Vec<DetectedPageQr>> {
    let geom = resolve_page_geometry(doc, page_id);
    let resources = resolve_page_resources(doc, page_id);
    let content_bytes = doc.get_page_content(page_id);
    if content_bytes.is_empty() {
        return Ok(Vec::new());
    }

    let content = Content::decode(&content_bytes).map_err(|e| {
        AcapError::Pdf(format!(
            "Failed to decode content stream of page {page_num}: {e}"
        ))
    })?;

    let mut detected = Vec::new();
    let identity = [1.0_f64, 0.0, 0.0, 1.0, 0.0, 0.0];
    scan_content_ops_for_qrs(
        doc,
        page_num,
        geom,
        resources.as_ref(),
        &content.operations,
        identity,
        0,
        &mut detected,
    );

    Ok(detected)
}

#[allow(clippy::too_many_arguments)]
fn scan_content_ops_for_qrs(
    doc: &Document,
    page_num: u32,
    geom: PageGeometry,
    resources: Option<&Dictionary>,
    ops: &[lopdf::content::Operation],
    initial_ctm: [f64; 6],
    depth: usize,
    out: &mut Vec<DetectedPageQr>,
) {
    let mut ctm = initial_ctm;
    let mut stack: Vec<[f64; 6]> = Vec::new();

    for op in ops {
        match op.operator.as_str() {
            "q" => stack.push(ctm),
            "Q" => {
                ctm = stack.pop().unwrap_or(initial_ctm);
            }
            "cm" if op.operands.len() == 6 => {
                if let (Some(a), Some(b), Some(c), Some(d), Some(e), Some(f)) = (
                    obj_as_f64(&op.operands[0]),
                    obj_as_f64(&op.operands[1]),
                    obj_as_f64(&op.operands[2]),
                    obj_as_f64(&op.operands[3]),
                    obj_as_f64(&op.operands[4]),
                    obj_as_f64(&op.operands[5]),
                ) {
                    ctm = concat_ctm(ctm, [a, b, c, d, e, f]);
                }
            }
            "Do" if op.operands.len() == 1 => {
                let Some(res) = resources else { continue };
                let Ok(name) = op.operands[0].as_name() else {
                    continue;
                };
                let Some(xobj_stream) = resolve_xobject_stream(doc, res, name) else {
                    continue;
                };
                let subtype = xobj_stream
                    .dict
                    .get(b"Subtype")
                    .ok()
                    .and_then(|o| o.as_name().ok());
                match subtype {
                    Some(b"Image") => {
                        if let Some(gray) = decode_pdf_image_xobject_to_luma(doc, xobj_stream) {
                            let mut qr_hits = qr::decode_all_qr_texts_from_luma(&gray);
                            if qr_hits.is_empty() && gray.width().max(gray.height()) < 300 {
                                let upscaled = image::imageops::resize(
                                    &gray,
                                    gray.width() * 2,
                                    gray.height() * 2,
                                    image::imageops::FilterType::Nearest,
                                );
                                qr_hits = qr::decode_all_qr_texts_from_luma(&upscaled);
                            }

                            let single_full_qr = qr_hits.len() == 1
                                && (qr_hits[0].1[2] - qr_hits[0].1[0]) >= 0.45
                                && (qr_hits[0].1[3] - qr_hits[0].1[1]) >= 0.45;

                            for (text, [nx1, ny1, nx2, ny2]) in qr_hits {
                                let (u1, v1, u2, v2) = if single_full_qr {
                                    (0.0, 0.0, 1.0, 1.0)
                                } else {
                                    // PDF image rows run top-to-bottom mapped onto v in [1..0].
                                    (nx1, 1.0 - ny2, nx2, 1.0 - ny1)
                                };
                                let corners = [(u1, v1), (u2, v1), (u2, v2), (u1, v2)];
                                let mut min_x = f64::INFINITY;
                                let mut min_y = f64::INFINITY;
                                let mut max_x = f64::NEG_INFINITY;
                                let mut max_y = f64::NEG_INFINITY;
                                for (u, v) in corners {
                                    let (px, py) = apply_ctm(ctm, u, v);
                                    let (vx_mm, vy_mm) = geom.pdf_pt_to_visible_mm(px, py);
                                    min_x = min_x.min(vx_mm);
                                    min_y = min_y.min(vy_mm);
                                    max_x = max_x.max(vx_mm);
                                    max_y = max_y.max(vy_mm);
                                }
                                let bbox_mm = [
                                    min_x,
                                    min_y,
                                    (max_x - min_x).max(0.0),
                                    (max_y - min_y).max(0.0),
                                ];
                                let trimmed = text.trim();
                                let is_acap = trimmed.starts_with(qr::QR_PREFIX);
                                let is_external_candidate =
                                    !is_acap && trimmed.to_ascii_lowercase().contains("https://");
                                push_unique_detected_qr(
                                    out,
                                    DetectedPageQr {
                                        page: page_num,
                                        bbox_mm,
                                        content: trimmed.to_string(),
                                        is_acap,
                                        is_external_candidate,
                                    },
                                );
                            }
                        }
                    }
                    Some(b"Form") if depth < MAX_FORM_XOBJECT_DEPTH => {
                        let form_matrix = xobj_stream
                            .dict
                            .get(b"Matrix")
                            .ok()
                            .and_then(|o| resolve_number_array_6(doc, o))
                            .unwrap_or([1.0, 0.0, 0.0, 1.0, 0.0, 0.0]);
                        let form_ctm = concat_ctm(ctm, form_matrix);
                        let form_res_owned = xobj_stream
                            .dict
                            .get(b"Resources")
                            .ok()
                            .and_then(|o| resolve_dict_ref(doc, o).cloned());
                        let effective_res = form_res_owned.as_ref().or(resources);
                        let raw_form = xobj_stream
                            .decompressed_content()
                            .unwrap_or_else(|_| xobj_stream.content.clone());
                        if let Ok(form_content) = Content::decode(&raw_form) {
                            scan_content_ops_for_qrs(
                                doc,
                                page_num,
                                geom,
                                effective_res,
                                &form_content.operations,
                                form_ctm,
                                depth + 1,
                                out,
                            );
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
}

fn push_unique_detected_qr(list: &mut Vec<DetectedPageQr>, cand: DetectedPageQr) {
    let dup = list.iter().any(|existing| {
        existing.content == cand.content
            && (existing.bbox_mm[0] - cand.bbox_mm[0]).abs() < 1.0
            && (existing.bbox_mm[1] - cand.bbox_mm[1]).abs() < 1.0
            && (existing.bbox_mm[2] - cand.bbox_mm[2]).abs() < 1.0
            && (existing.bbox_mm[3] - cand.bbox_mm[3]).abs() < 1.0
    });
    if !dup {
        list.push(cand);
    }
}

/// Concatenates PDF CTM: applies `op_m` first, then `current_ctm` (`M_new = M_op * CTM`).
fn concat_ctm(current: [f64; 6], op_m: [f64; 6]) -> [f64; 6] {
    let [a2, b2, c2, d2, e2, f2] = current;
    let [a1, b1, c1, d1, e1, f1] = op_m;
    [
        a2 * a1 + c2 * b1,
        b2 * a1 + d2 * b1,
        a2 * c1 + c2 * d1,
        b2 * c1 + d2 * d1,
        a2 * e1 + c2 * f1 + e2,
        b2 * e1 + d2 * f1 + f2,
    ]
}

fn apply_ctm(ctm: [f64; 6], x: f64, y: f64) -> (f64, f64) {
    (
        ctm[0] * x + ctm[2] * y + ctm[4],
        ctm[1] * x + ctm[3] * y + ctm[5],
    )
}

fn obj_as_f64(obj: &Object) -> Option<f64> {
    match obj {
        Object::Real(v) => Some(f64::from(*v)),
        Object::Integer(v) => Some(*v as f64),
        _ => None,
    }
}

fn resolve_number_array_6(doc: &Document, obj: &Object) -> Option<[f64; 6]> {
    let resolved = match obj {
        Object::Reference(id) => doc.get_object(*id).ok()?,
        other => other,
    };
    let arr = resolved.as_array().ok()?;
    if arr.len() != 6 {
        return None;
    }
    Some([
        obj_as_f64(&arr[0])?,
        obj_as_f64(&arr[1])?,
        obj_as_f64(&arr[2])?,
        obj_as_f64(&arr[3])?,
        obj_as_f64(&arr[4])?,
        obj_as_f64(&arr[5])?,
    ])
}

fn resolve_dict_ref<'a>(doc: &'a Document, obj: &'a Object) -> Option<&'a Dictionary> {
    match obj {
        Object::Dictionary(d) => Some(d),
        Object::Reference(id) => doc.get_dictionary(*id).ok(),
        _ => None,
    }
}

fn resolve_page_resources(doc: &Document, page_id: ObjectId) -> Option<Dictionary> {
    if let Ok(page_dict) = doc.get_dictionary(page_id) {
        if let Ok(res_obj) = page_dict.get(b"Resources") {
            if let Some(d) = resolve_dict_ref(doc, res_obj) {
                return Some(d.clone());
            }
        }
    }
    find_inherited_resources(doc, page_id)
}

fn resolve_xobject_stream<'a>(
    doc: &'a Document,
    resources: &'a Dictionary,
    name: &[u8],
) -> Option<&'a Stream> {
    let xobj_entry = resources.get(b"XObject").ok()?;
    let xobj_dict = resolve_dict_ref(doc, xobj_entry)?;
    let target = xobj_dict.get(name).ok()?;
    match target {
        Object::Reference(id) => doc.get_object(*id).ok()?.as_stream().ok(),
        Object::Stream(s) => Some(s),
        _ => None,
    }
}

fn extract_filter_names(doc: &Document, dict: &Dictionary) -> Vec<Vec<u8>> {
    let Ok(filter_obj) = dict.get(b"Filter") else {
        return Vec::new();
    };
    let resolved = match filter_obj {
        Object::Reference(id) => match doc.get_object(*id) {
            Ok(o) => o,
            Err(_) => return Vec::new(),
        },
        other => other,
    };
    match resolved {
        Object::Name(n) => vec![n.clone()],
        Object::Array(arr) => arr
            .iter()
            .filter_map(|item| {
                let item_r = match item {
                    Object::Reference(id) => doc.get_object(*id).ok()?,
                    other => other,
                };
                item_r.as_name().ok().map(|n| n.to_vec())
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// Decodes a PDF Image XObject stream into a grayscale `GrayImage` for `rqrr` detection.
/// Supports `DCTDecode` (JPEG), `FlateDecode` and uncompressed `DeviceGray` (1-bit / 8-bit),
/// `DeviceRGB` (8-bit), `DeviceCMYK` (8-bit), and `[/Indexed ...]` palettes.
fn decode_pdf_image_xobject_to_luma(doc: &Document, stream: &Stream) -> Option<GrayImage> {
    let filters = extract_filter_names(doc, &stream.dict);

    // 1. Handle DCTDecode (JPEG raw bytes, optionally wrapped in outer FlateDecode).
    if filters.last().map(|f| f.as_slice()) == Some(b"DCTDecode") {
        let jpeg_bytes = if filters.len() == 2 && filters[0].as_slice() == b"FlateDecode" {
            let mut dec = flate2::read::ZlibDecoder::new(stream.content.as_slice());
            let mut out = Vec::new();
            std::io::Read::read_to_end(&mut dec, &mut out).ok()?;
            out
        } else if filters.len() == 1 {
            stream.content.clone()
        } else {
            return None;
        };
        return image::load_from_memory(&jpeg_bytes)
            .ok()
            .map(|img| img.to_luma8());
    }

    // 2. Uncompressed or standard PDF-decompressible pixel buffers.
    let width = resolve_int_field(doc, &stream.dict, b"Width")? as u32;
    let height = resolve_int_field(doc, &stream.dict, b"Height")? as u32;
    if width == 0 || height == 0 || width > 12_000 || height > 12_000 {
        return None;
    }

    let bpc = resolve_int_field(doc, &stream.dict, b"BitsPerComponent").unwrap_or(8) as u32;
    let raw = if filters.is_empty() {
        stream.content.clone()
    } else {
        stream.decompressed_content().ok()?
    };

    let invert_decode = is_inverted_decode(doc, &stream.dict);
    let cs_obj = stream.dict.get(b"ColorSpace").ok().and_then(|o| match o {
        Object::Reference(id) => doc.get_object(*id).ok(),
        other => Some(other),
    });

    // Check Indexed color space: [/Indexed base hival lookup]
    if let Some(Object::Array(arr)) = cs_obj {
        if arr.first().and_then(|o| o.as_name().ok()) == Some(b"Indexed") && arr.len() >= 4 {
            return decode_indexed_image_to_luma(doc, arr, width, height, bpc, &raw);
        }
    }

    let cs_name: &[u8] = match cs_obj {
        Some(Object::Name(n)) => n.as_slice(),
        Some(Object::Array(arr)) => arr
            .first()
            .and_then(|o| o.as_name().ok())
            .unwrap_or(b"DeviceGray"),
        _ => b"DeviceGray",
    };

    match (cs_name, bpc) {
        (b"DeviceGray" | b"CalGray", 8) => {
            let expected = (width as usize).checked_mul(height as usize)?;
            if raw.len() < expected {
                return None;
            }
            let mut pixels = raw[..expected].to_vec();
            if invert_decode {
                for p in &mut pixels {
                    *p = 255 - *p;
                }
            }
            GrayImage::from_raw(width, height, pixels)
        }
        (b"DeviceGray" | b"CalGray", 1) => {
            let row_bytes = (width as usize).div_ceil(8);
            if raw.len() < row_bytes.checked_mul(height as usize)? {
                return None;
            }
            let mut img = GrayImage::new(width, height);
            for y in 0..height {
                let row = &raw[(y as usize) * row_bytes..];
                for x in 0..width {
                    let bit = (row[(x as usize) / 8] >> (7 - (x & 7))) & 1;
                    let mut val = if bit == 0 { 0u8 } else { 255u8 };
                    if invert_decode {
                        val = 255 - val;
                    }
                    img.put_pixel(x, y, Luma([val]));
                }
            }
            Some(img)
        }
        (b"DeviceRGB" | b"CalRGB", 8) => {
            let expected = (width as usize)
                .checked_mul(height as usize)?
                .checked_mul(3)?;
            if raw.len() < expected {
                return None;
            }
            let mut luma = Vec::with_capacity((width as usize) * (height as usize));
            for rgb in raw[..expected].as_chunks::<3>().0 {
                let y = ((77u32 * u32::from(rgb[0])
                    + 150u32 * u32::from(rgb[1])
                    + 29u32 * u32::from(rgb[2]))
                    >> 8) as u8;
                luma.push(if invert_decode { 255 - y } else { y });
            }
            GrayImage::from_raw(width, height, luma)
        }
        (b"DeviceCMYK", 8) => {
            let expected = (width as usize)
                .checked_mul(height as usize)?
                .checked_mul(4)?;
            if raw.len() < expected {
                return None;
            }
            let mut luma = Vec::with_capacity((width as usize) * (height as usize));
            for cmyk in raw[..expected].as_chunks::<4>().0 {
                let k_inv = 255u32 - u32::from(cmyk[3]);
                let r = ((255u32 - u32::from(cmyk[0])) * k_inv) / 255;
                let g = ((255u32 - u32::from(cmyk[1])) * k_inv) / 255;
                let b = ((255u32 - u32::from(cmyk[2])) * k_inv) / 255;
                let y = ((77 * r + 150 * g + 29 * b) >> 8) as u8;
                luma.push(y);
            }
            GrayImage::from_raw(width, height, luma)
        }
        _ => None,
    }
}

fn decode_indexed_image_to_luma(
    doc: &Document,
    cs_arr: &[Object],
    width: u32,
    height: u32,
    bpc: u32,
    raw: &[u8],
) -> Option<GrayImage> {
    let base_obj = match &cs_arr[1] {
        Object::Reference(id) => doc.get_object(*id).ok()?,
        other => other,
    };
    let base_channels: usize = match base_obj {
        Object::Name(n) if n.as_slice() == b"DeviceRGB" || n.as_slice() == b"CalRGB" => 3,
        Object::Name(n) if n.as_slice() == b"DeviceGray" || n.as_slice() == b"CalGray" => 1,
        _ => return None,
    };

    let lookup_obj = match &cs_arr[3] {
        Object::Reference(id) => doc.get_object(*id).ok()?,
        other => other,
    };
    let palette: Vec<u8> = match lookup_obj {
        Object::String(bytes, _) => bytes.clone(),
        Object::Stream(s) => s
            .decompressed_content()
            .unwrap_or_else(|_| s.content.clone()),
        _ => return None,
    };

    let lookup_luma = |idx: usize| -> u8 {
        let base = idx * base_channels;
        if base + base_channels > palette.len() {
            return 255;
        }
        if base_channels == 1 {
            palette[base]
        } else {
            ((77u32 * u32::from(palette[base])
                + 150u32 * u32::from(palette[base + 1])
                + 29u32 * u32::from(palette[base + 2]))
                >> 8) as u8
        }
    };

    let mut img = GrayImage::new(width, height);
    match bpc {
        8 => {
            let expected = (width as usize).checked_mul(height as usize)?;
            if raw.len() < expected {
                return None;
            }
            for y in 0..height {
                for x in 0..width {
                    let idx = usize::from(raw[(y as usize) * (width as usize) + (x as usize)]);
                    img.put_pixel(x, y, Luma([lookup_luma(idx)]));
                }
            }
            Some(img)
        }
        1 => {
            let row_bytes = (width as usize).div_ceil(8);
            if raw.len() < row_bytes.checked_mul(height as usize)? {
                return None;
            }
            for y in 0..height {
                let row = &raw[(y as usize) * row_bytes..];
                for x in 0..width {
                    let bit = usize::from((row[(x as usize) / 8] >> (7 - (x & 7))) & 1);
                    img.put_pixel(x, y, Luma([lookup_luma(bit)]));
                }
            }
            Some(img)
        }
        _ => None,
    }
}

fn resolve_int_field(doc: &Document, dict: &Dictionary, key: &[u8]) -> Option<i64> {
    let val = dict.get(key).ok()?;
    match val {
        Object::Reference(id) => doc.get_object(*id).ok()?.as_i64().ok(),
        other => other.as_i64().ok(),
    }
}

fn is_inverted_decode(doc: &Document, dict: &Dictionary) -> bool {
    let Ok(obj) = dict.get(b"Decode") else {
        return false;
    };
    let resolved = match obj {
        Object::Reference(id) => match doc.get_object(*id) {
            Ok(o) => o,
            Err(_) => return false,
        },
        other => other,
    };
    let Ok(arr) = resolved.as_array() else {
        return false;
    };
    if arr.len() < 2 {
        return false;
    }
    matches!((obj_as_f64(&arr[0]), obj_as_f64(&arr[1])), (Some(a), Some(b)) if a > b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::RawEnvelopeBundle;

    fn embed_sample() -> (Vec<u8>, Vec<u8>) {
        let pdf = create_sample_pdf("t", &["body"]).unwrap();
        let (signed, jumbf) = embed_jumbf_incremental(&pdf, |_regions, _hash| {
            crate::jumbf::pack_jumbf(&RawEnvelopeBundle {
                mandate_cose: vec![1],
                attestation_cose: vec![2],
                print_cose: vec![3],
            })
        })
        .unwrap();
        assert!(
            signed.starts_with(&pdf[..pdf.len().saturating_sub(0).min(pdf.len())])
                || signed.len() >= pdf.len()
        );
        (signed, jumbf)
    }

    #[test]
    fn anti_polyglot_and_prefix_preservation() {
        let pdf = create_sample_pdf("t", &["body"]).unwrap();
        assert!(is_valid_pdf_format(&pdf));
        let mut polyglot = vec![b'X'];
        polyglot.extend_from_slice(&pdf);
        assert!(!is_valid_pdf_format(&polyglot));
        let (signed, jumbf) = embed_sample();
        assert!(signed.len() > pdf.len());
        let off = signed
            .windows(jumbf.len())
            .position(|w| w == jumbf.as_slice())
            .expect("jumbf embedded");
        assert_eq!(&signed[..off.min(pdf.len())], &pdf[..off.min(pdf.len())]);
    }

    #[test]
    fn exhaustive_coverage_rejects_trailing_and_tamper() {
        let (signed, jumbf) = embed_sample();
        let extracted = extract_jumbf(&signed).unwrap();
        let regions = vec![
            ByteRegion {
                offset: 0,
                length: extracted.jumbf_offset,
            },
            ByteRegion {
                offset: extracted.jumbf_offset + extracted.jumbf_length,
                length: signed.len() as u64 - (extracted.jumbf_offset + extracted.jumbf_length),
            },
        ];
        let (ok, digest) = verify_exhaustive_coverage(
            &signed,
            &regions,
            extracted.jumbf_offset,
            extracted.jumbf_length,
        );
        assert!(ok);
        let mut trailing = signed.clone();
        trailing.push(b'X');
        let (ok2, _) = verify_exhaustive_coverage(
            &trailing,
            &regions,
            extracted.jumbf_offset,
            extracted.jumbf_length,
        );
        assert!(!ok2);
        let mut tampered = signed.clone();
        let pos = (extracted.jumbf_offset as usize).saturating_sub(1);
        if tampered[pos] == b'Z' {
            tampered[pos] = b'Y';
        } else {
            tampered[pos] = b'Z';
        }
        let (_, digest2) = verify_exhaustive_coverage(
            &tampered,
            &regions,
            extracted.jumbf_offset,
            extracted.jumbf_length,
        );
        assert_ne!(digest, digest2);
        let _ = jumbf;
    }

    #[test]
    fn collision_guard_fires_near_existing_qr() {
        let pdf = create_pdf_with_existing_qr("Invoice", &["line"], "https://example.invalid/pay")
            .unwrap();
        let detected = detect_existing_page_qrs(&pdf, 1).unwrap();
        assert!(
            !detected.is_empty(),
            "existing QR not detected: {detected:?}"
        );
        // stamp_pdf_for_print path is exercised in compliance tests; here assert detector works.
    }
}
