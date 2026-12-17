use node115_four_word_prefix::{Decoder, Error, Fields};
use node115_u64_reader_state::Error as ReadError;

fn push_varint(out: &mut Vec<u8>, v: u64) {
    if v <= 250 {
        out.push(v as u8);
    } else if v <= u16::MAX as u64 {
        out.push(251);
        out.extend_from_slice(&(v as u16).to_le_bytes());
    } else if v <= u32::MAX as u64 {
        out.push(252);
        out.extend_from_slice(&(v as u32).to_le_bytes());
    } else {
        out.push(253);
        out.extend_from_slice(&v.to_le_bytes());
    }
}

#[test]
fn decodes_mode0_and_mode1_varint_widths_preserving_trailing_bytes_and_charge() {
    let mut buf = Vec::new();
    for w in [1u64, 251, 0x0102_0304, u64::MAX] {
        push_varint(&mut buf, w);
    }
    buf.push(0); // mode 0: no tail
    buf.extend_from_slice(&[0xaa, 0xbb]);

    // Four distinct charge8 calls (32) + mode charge1 (1) = 33.
    let mut dec = Decoder::new(&buf, Some(33), 0);
    assert_eq!(
        dec.decode(),
        Ok(Fields {
            words: [1, 251, 0x0102_0304, u64::MAX],
            tail: None,
        })
    );
    assert_eq!(dec.charged(), 33);
    assert_eq!(dec.remaining(), &[0xaa, 0xbb]);

    let mut buf1 = Vec::new();
    for w in [0u64, 250, 65_535, 65_536] {
        push_varint(&mut buf1, w);
    }
    buf1.push(1); // mode 1: tail word
    push_varint(&mut buf1, 0xdead_beef_cafe_babe);
    buf1.push(0x99);

    let mut dec1 = Decoder::new(&buf1, Some(41), 0);
    assert_eq!(
        dec1.decode(),
        Ok(Fields {
            words: [0, 250, 65_535, 65_536],
            tail: Some(0xdead_beef_cafe_babe),
        })
    );
    assert_eq!(dec1.charged(), 41);
    assert_eq!(dec1.remaining(), &[0x99]);
}

#[test]
fn rejects_invalid_mode_limit_overflow_and_truncation_retaining_partial_state() {
    // 4 single-byte varints (charge = 32) + invalid mode byte 2 (charge = 33).
    let bad_mode = [1u8, 2, 3, 4, 2, 0xff];
    let mut dec = Decoder::new(&bad_mode, Some(64), 0);
    assert_eq!(dec.decode(), Err(Error::Mode { found_raw: 2 }));
    assert_eq!(dec.charged(), 33);
    assert_eq!(dec.remaining(), &[0xff]);

    // Mode byte rejected by exact limit boundary (32 allows 4 words, fails mode charge +1).
    let mut lim_dec = Decoder::new(&bad_mode, Some(32), 0);
    assert_eq!(lim_dec.decode(), Err(Error::Read(ReadError::Limit)));
    assert_eq!(lim_dec.charged(), 33);
    assert_eq!(lim_dec.remaining(), &[2, 0xff]);

    // Checked add overflow on mode charge (u64::MAX).
    let mut ovf = Decoder::new(&bad_mode, Some(u64::MAX), u64::MAX - 32);
    assert_eq!(ovf.decode(), Err(Error::Read(ReadError::Limit)));
    assert_eq!(ovf.charged(), u64::MAX);

    // Truncated right before mode byte.
    let trunc4 = [1u8, 2, 3, 4];
    let mut tdec = Decoder::new(&trunc4, None, 0);
    assert_eq!(
        tdec.decode(),
        Err(Error::Read(ReadError::UnexpectedEnd { additional: 1 }))
    );
    assert!(tdec.remaining().is_empty());

    // Truncated inside mode 1 tail u64 varint (marker 253 expects 8 bytes, only 3 present).
    let trunc_tail = [1u8, 2, 3, 4, 1, 253, 0x11, 0x22, 0x33];
    let mut ttdec = Decoder::new(&trunc_tail, None, 0);
    assert_eq!(
        ttdec.decode(),
        Err(Error::Read(ReadError::UnexpectedEnd { additional: 5 }))
    );
    assert_eq!(ttdec.remaining(), &[0x11, 0x22, 0x33]);
}
