//! ISO/IEC 19566-5 JUMBF container packer and parser for ACAP `AuthorityEnvelope` (v1.0 §5.1 & v1.5 §1).
//!
//! Wire layout:
//! ```text
//! Superbox ("jumb")
//!   ├── Description Box ("jumd")
//!   │     ├── UUID (16 bytes): ACAP_JUMBF_UUID
//!   │     ├── Toggles (1 byte): 0x03 (requestable | label_present)
//!   │     └── Label (UTF-8 NUL-terminated): "acap.authority_envelope\0"
//!   └── CBOR Content Box ("cbor")
//!         └── Deterministic CBOR array: [mandate_cose_bstr, attestation_cose_bstr, print_cose_bstr]
//! ```

use ciborium::value::Value as CborValue;

use crate::crypto::{decode_cbor_value, encode_deterministic_cbor_value};
use crate::error::{AcapError, Result};
use crate::model::RawEnvelopeBundle;

/// JUMBF superbox type (`jumb`).
const BOX_TYPE_JUMB: [u8; 4] = *b"jumb";
/// JUMBF description box type (`jumd`).
const BOX_TYPE_JUMD: [u8; 4] = *b"jumd";
/// JUMBF CBOR content box type (`cbor`).
const BOX_TYPE_CBOR: [u8; 4] = *b"cbor";

/// Description box toggles: bit 0 = requestable (`0x01`), bit 1 = label present (`0x02`).
const JUMD_TOGGLES_REQUESTABLE_AND_LABEL: u8 = 0x03;

/// Canonical JUMBF label identifying an ACAP AuthorityEnvelope superbox.
pub const ACAP_JUMBF_LABEL: &str = "acap.authority_envelope";

/// Fixed 16-byte UUID identifying the ACAP AuthorityEnvelope JUMBF content type (RFC 4122 v4/variant 1).
pub const ACAP_JUMBF_UUID: [u8; 16] = [
    0x41, 0x43, 0x41, 0x50, 0x00, 0x01, 0x4E, 0x56, 0x80, 0x00, 0x48, 0x41, 0x4E, 0x47, 0x41, 0x4C,
];

/// Packs the three sibling `COSE_Sign1` envelopes into a standards-compliant ISO/IEC 19566-5
/// JUMBF superbox (`jumb` -> `jumd` + `cbor`).
pub fn pack_jumbf(bundle: &RawEnvelopeBundle) -> Result<Vec<u8>> {
    // Build jumd payload: 16-byte UUID + 1-byte toggles + NUL-terminated UTF-8 label
    let mut jumd_payload = Vec::with_capacity(16 + 1 + ACAP_JUMBF_LABEL.len() + 1);
    jumd_payload.extend_from_slice(&ACAP_JUMBF_UUID);
    jumd_payload.push(JUMD_TOGGLES_REQUESTABLE_AND_LABEL);
    jumd_payload.extend_from_slice(ACAP_JUMBF_LABEL.as_bytes());
    jumd_payload.push(0x00);

    let jumd_box = encode_box(BOX_TYPE_JUMD, &jumd_payload)?;

    // Build deterministic CBOR array [mandate_cose, attestation_cose, print_cose]
    let cbor_array = CborValue::Array(vec![
        CborValue::Bytes(bundle.mandate_cose.clone()),
        CborValue::Bytes(bundle.attestation_cose.clone()),
        CborValue::Bytes(bundle.print_cose.clone()),
    ]);
    let cbor_payload = encode_deterministic_cbor_value(&cbor_array)?;
    let cbor_box = encode_box(BOX_TYPE_CBOR, &cbor_payload)?;

    // Wrap both inside the outer jumb superbox
    let mut superbox_payload = Vec::with_capacity(jumd_box.len() + cbor_box.len());
    superbox_payload.extend_from_slice(&jumd_box);
    superbox_payload.extend_from_slice(&cbor_box);

    encode_box(BOX_TYPE_JUMB, &superbox_payload)
}

/// Parses and validates an ISO/IEC 19566-5 JUMBF superbox carrying an ACAP `RawEnvelopeBundle`.
pub fn unpack_jumbf(bytes: &[u8]) -> Result<RawEnvelopeBundle> {
    let (outer_type, outer_payload, consumed) = decode_box(bytes)?;
    if outer_type != BOX_TYPE_JUMB {
        return Err(AcapError::Jumbf(format!(
            "expected outer 'jumb' box, got {:?}",
            String::from_utf8_lossy(&outer_type)
        )));
    }
    if consumed != bytes.len() {
        return Err(AcapError::Jumbf(format!(
            "JUMBF superbox length ({consumed}) does not match input buffer ({})",
            bytes.len()
        )));
    }

    // First child MUST be jumd
    let (jumd_type, jumd_payload, jumd_consumed) = decode_box(outer_payload)?;
    if jumd_type != BOX_TYPE_JUMD {
        return Err(AcapError::Jumbf(format!(
            "expected first child 'jumd' box, got {:?}",
            String::from_utf8_lossy(&jumd_type)
        )));
    }
    validate_jumd(jumd_payload)?;

    // Second child MUST be cbor
    let remaining = &outer_payload[jumd_consumed..];
    if remaining.is_empty() {
        return Err(AcapError::Jumbf(
            "JUMBF superbox missing 'cbor' content box".into(),
        ));
    }
    let (cbor_type, cbor_payload, cbor_consumed) = decode_box(remaining)?;
    if cbor_type != BOX_TYPE_CBOR {
        return Err(AcapError::Jumbf(format!(
            "expected 'cbor' content box, got {:?}",
            String::from_utf8_lossy(&cbor_type)
        )));
    }
    if cbor_consumed != remaining.len() {
        return Err(AcapError::Jumbf(
            "unexpected trailing boxes inside ACAP JUMBF superbox".into(),
        ));
    }

    let cbor_val = decode_cbor_value(cbor_payload)?;
    let items = match cbor_val {
        CborValue::Array(arr) => arr,
        _ => {
            return Err(AcapError::Jumbf(
                "ACAP JUMBF CBOR payload must be a 3-element array".into(),
            ))
        }
    };
    if items.len() != 3 {
        return Err(AcapError::Jumbf(format!(
            "expected 3 COSE envelopes in ACAP JUMBF CBOR array, found {}",
            items.len()
        )));
    }

    let mut iter = items.into_iter();
    let mandate_cose = expect_bstr(iter.next().unwrap(), "mandate_cose")?;
    let attestation_cose = expect_bstr(iter.next().unwrap(), "attestation_cose")?;
    let print_cose = expect_bstr(iter.next().unwrap(), "print_cose")?;

    Ok(RawEnvelopeBundle {
        mandate_cose,
        attestation_cose,
        print_cose,
    })
}

fn validate_jumd(payload: &[u8]) -> Result<()> {
    if payload.len() < 17 {
        return Err(AcapError::Jumbf(
            "jumd payload too short (< 17 bytes)".into(),
        ));
    }
    let uuid = &payload[0..16];
    if uuid != ACAP_JUMBF_UUID {
        return Err(AcapError::Jumbf(
            "jumd UUID does not match ACAP AuthorityEnvelope UUID".into(),
        ));
    }
    let toggles = payload[16];
    if toggles != JUMD_TOGGLES_REQUESTABLE_AND_LABEL {
        return Err(AcapError::Jumbf(format!(
            "unexpected jumd toggles 0x{toggles:02x}, expected 0x{JUMD_TOGGLES_REQUESTABLE_AND_LABEL:02x}"
        )));
    }
    let label_slice = &payload[17..];
    let nul_pos = label_slice
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| AcapError::Jumbf("jumd label missing NUL terminator".into()))?;
    if nul_pos + 1 != label_slice.len() {
        return Err(AcapError::Jumbf(format!(
            "unexpected {} trailing byte(s) after jumd label NUL terminator",
            label_slice.len() - (nul_pos + 1)
        )));
    }
    let label = std::str::from_utf8(&label_slice[..nul_pos])
        .map_err(|_| AcapError::Jumbf("jumd label is not valid UTF-8".into()))?;
    if label != ACAP_JUMBF_LABEL {
        return Err(AcapError::Jumbf(format!(
            "unexpected jumd label '{label}', expected '{ACAP_JUMBF_LABEL}'"
        )));
    }
    Ok(())
}

fn encode_box(box_type: [u8; 4], payload: &[u8]) -> Result<Vec<u8>> {
    let total_len = 8u64
        .checked_add(payload.len() as u64)
        .ok_or_else(|| AcapError::Jumbf("JUMBF box size overflow".into()))?;

    if total_len <= u32::MAX as u64 {
        let mut out = Vec::with_capacity(total_len as usize);
        out.extend_from_slice(&(total_len as u32).to_be_bytes());
        out.extend_from_slice(&box_type);
        out.extend_from_slice(payload);
        Ok(out)
    } else {
        let xl_total = 16u64
            .checked_add(payload.len() as u64)
            .ok_or_else(|| AcapError::Jumbf("JUMBF XLBox size overflow".into()))?;
        let mut out = Vec::with_capacity(xl_total as usize);
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(&box_type);
        out.extend_from_slice(&xl_total.to_be_bytes());
        out.extend_from_slice(payload);
        Ok(out)
    }
}

fn decode_box(input: &[u8]) -> Result<([u8; 4], &[u8], usize)> {
    if input.len() < 8 {
        return Err(AcapError::Jumbf(format!(
            "truncated JUMBF box header ({} bytes)",
            input.len()
        )));
    }
    let lbox = u32::from_be_bytes([input[0], input[1], input[2], input[3]]);
    let tbox = [input[4], input[5], input[6], input[7]];

    let (header_len, total_len) = match lbox {
        0 => (8usize, input.len()),
        1 => {
            if input.len() < 16 {
                return Err(AcapError::Jumbf("truncated JUMBF XLBox header".into()));
            }
            let xl = u64::from_be_bytes([
                input[8], input[9], input[10], input[11], input[12], input[13], input[14],
                input[15],
            ]);
            let total = usize::try_from(xl)
                .map_err(|_| AcapError::Jumbf("JUMBF XLBox exceeds addressable memory".into()))?;
            (16usize, total)
        }
        n => (8usize, n as usize),
    };

    if total_len < header_len || total_len > input.len() {
        return Err(AcapError::Jumbf(format!(
            "invalid JUMBF box length {total_len} (header {header_len}, available {})",
            input.len()
        )));
    }

    Ok((tbox, &input[header_len..total_len], total_len))
}

fn expect_bstr(val: CborValue, field: &str) -> Result<Vec<u8>> {
    match val {
        CborValue::Bytes(b) => Ok(b),
        _ => Err(AcapError::Jumbf(format!(
            "expected CBOR byte string for {field} inside JUMBF container"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jumbf_pack_and_unpack_round_trip() {
        let bundle = RawEnvelopeBundle {
            mandate_cose: vec![0xd2, 0x84, 0x01, 0x02, 0x03],
            attestation_cose: vec![0xd2, 0x84, 0x10, 0x20, 0x30, 0x40],
            print_cose: vec![0xd2, 0x84, 0xaa, 0xbb],
        };
        let packed = pack_jumbf(&bundle).unwrap();
        assert_eq!(&packed[4..8], b"jumb");
        assert_eq!(&packed[12..16], b"jumd");
        let unpacked = unpack_jumbf(&packed).unwrap();
        assert_eq!(unpacked, bundle);
    }

    #[test]
    fn jumbf_rejects_corrupted_boxes_and_trailing_bytes() {
        let bundle = RawEnvelopeBundle {
            mandate_cose: vec![1, 2, 3],
            attestation_cose: vec![4, 5, 6],
            print_cose: vec![7, 8, 9],
        };
        let packed = pack_jumbf(&bundle).unwrap();

        // Trailing garbage byte
        let mut with_trailing = packed.clone();
        with_trailing.push(0x00);
        assert!(unpack_jumbf(&with_trailing).is_err());

        // Wrong outer type
        let mut bad_outer = packed.clone();
        bad_outer[4..8].copy_from_slice(b"xxxx");
        assert!(unpack_jumbf(&bad_outer).is_err());

        // Wrong UUID byte inside jumd
        let mut bad_uuid = packed.clone();
        bad_uuid[16] ^= 0xff;
        assert!(unpack_jumbf(&bad_uuid).is_err());

        // Truncated buffer
        assert!(unpack_jumbf(&packed[..packed.len() - 3]).is_err());

        // Unexpected toggles byte inside jumd (e.g. extra bit set: 0x07)
        let mut bad_toggles = packed.clone();
        bad_toggles[32] = 0x07;
        assert!(unpack_jumbf(&bad_toggles).is_err());

        // Smuggled trailing bytes after jumd label NUL terminator
        let mut smuggled_jumd = Vec::new();
        smuggled_jumd.extend_from_slice(&ACAP_JUMBF_UUID);
        smuggled_jumd.push(JUMD_TOGGLES_REQUESTABLE_AND_LABEL);
        smuggled_jumd.extend_from_slice(ACAP_JUMBF_LABEL.as_bytes());
        smuggled_jumd.push(0x00);
        smuggled_jumd.extend_from_slice(b"SMUGGLED");
        let bad_jumd_box = encode_box(BOX_TYPE_JUMD, &smuggled_jumd).unwrap();
        let cbor_arr = CborValue::Array(vec![
            CborValue::Bytes(vec![1]),
            CborValue::Bytes(vec![2]),
            CborValue::Bytes(vec![3]),
        ]);
        let cbor_box = encode_box(
            BOX_TYPE_CBOR,
            &encode_deterministic_cbor_value(&cbor_arr).unwrap(),
        )
        .unwrap();
        let mut inner = Vec::new();
        inner.extend_from_slice(&bad_jumd_box);
        inner.extend_from_slice(&cbor_box);
        let smuggled_superbox = encode_box(BOX_TYPE_JUMB, &inner).unwrap();
        assert!(unpack_jumbf(&smuggled_superbox).is_err());
    }
}
