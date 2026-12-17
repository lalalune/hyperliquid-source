use bincode_fork::{
    decode_from_slice, encode_into_slice, standard, AllowedEnumVariants, Decode, DecodeError,
    DecoderImpl, IntegerType, SliceReader,
};

fn decode_hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn sample_decode_error(tag: u8) -> DecodeError {
    match tag {
        0 => DecodeError::UnexpectedEnd { additional: 7 },
        1 => DecodeError::InvalidBytesLength,
        2 => DecodeError::LimitExceeded,
        3 => DecodeError::InvalidIntegerType {
            expected: IntegerType::U32,
            found: IntegerType::U64,
        },
        4 => DecodeError::NonZeroTypeIsZero {
            non_zero_type: IntegerType::U64,
        },
        5 => DecodeError::UnexpectedVariant {
            type_name: "Sample",
            allowed: &AllowedEnumVariants::Range { min: 0, max: 2 },
            found: 9,
        },
        6 => DecodeError::Utf8 {
            inner: core::str::from_utf8([0xff].as_slice()).unwrap_err(),
        },
        7 => DecodeError::InvalidCharEncoding([0xff, 0, 0, 0]),
        8 => DecodeError::InvalidBooleanValue(2),
        9 => DecodeError::ArrayLengthMismatch {
            required: 4,
            found: 2,
        },
        10 => DecodeError::OutsideUsizeRange(u64::MAX),
        11 => DecodeError::EmptyEnum { type_name: "Empty" },
        12 => DecodeError::InvalidDuration {
            secs: 1,
            nanos: 1_000_000_000,
        },
        13 => DecodeError::InvalidSystemTime {
            duration: core::time::Duration::from_secs(1),
        },
        14 => DecodeError::CStringNulError { position: 3 },
        15 => DecodeError::Io {
            inner: std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof"),
            additional: 4,
        },
        16 => DecodeError::Other("other"),
        17 => DecodeError::OtherString(String::from("other-string")),
        _ => panic!("unexpected tag {tag}"),
    }
}

#[test]
fn matches_all_268_emulated_node115_bincode_fork_vectors() {
    let tsv = include_str!(
        "../../../research/work-items/RE-005-node115-serialization-behavior-emulation/vectors.tsv"
    );
    let mut counts = [0usize; 11];
    for line in tsv.lines().skip(1) {
        let cols: Vec<&str> = line.split('\t').collect();
        match cols[0] {
            "integer_type_fmt" => {
                let tag: u8 = cols[1].parse().unwrap();
                let it = IntegerType::from_raw(tag).unwrap();
                assert_eq!(it.as_raw(), tag);
                assert_eq!(format!("{it:?}"), cols[3]);
                counts[0] += 1;
            }
            "decode_error_debug" => {
                let tag: u8 = cols[1].parse().unwrap();
                let err = sample_decode_error(tag);
                let dbg = format!("{err:?}");
                let disp = format!("{err}");
                // Node #115 0x1609a70 Display delegates directly to Debug (0x16087a0)
                assert_eq!(disp, dbg, "Display/Debug mismatch for tag={tag}");
                assert!(
                    dbg.starts_with(cols[3]),
                    "tag={tag} expected variant {} in {dbg}",
                    cols[3]
                );
                if cols[4] != "unit" && !cols[4].starts_with("tuple(") {
                    let mut pos = 0usize;
                    for field in cols[4].split(',') {
                        let needle = format!("{field}: ");
                        let idx = dbg[pos..]
                            .find(&needle)
                            .unwrap_or_else(|| panic!("tag={tag} missing field {needle} in {dbg}"));
                        pos += idx + needle.len();
                    }
                }
                counts[1] += 1;
            }
            "decode_error_display" => {}
            kind if kind.starts_with("varint_") => {
                // Slow-path entry points (0x5822490 / 0x58225c0 / 0x5822710) are dispatched by
                // SliceReader whenever remaining <= 4 (u32) or <= 8 (u64/usize). On longer
                // buffers, SliceReader takes the fast path (0x5821150/0x5821250/0x5821340),
                // which returns identical values/errors and leaves consumed=0 on 253..=255
                // (verified directly by the 30 `decoder_*` vectors below).
                let raw = decode_hex(cols[1]);
                let expected_consumed: usize = cols[4]
                    .strip_prefix("consumed=")
                    .unwrap()
                    .parse()
                    .unwrap();
                let cfg = if kind.ends_with("_be") {
                    standard().with_big_endian()
                } else {
                    standard()
                };
                let mut dec = DecoderImpl::new(SliceReader::new(&raw), cfg);
                match kind {
                    "varint_u32_le" | "varint_u32_be" => {
                        let res = u32::decode(&mut dec);
                        let consumed = raw.len() - dec.reader().remaining().len();
                        check_varint_res(
                            res.map(|v| v as u64),
                            cols[2],
                            cols[3],
                            &raw,
                            consumed,
                            expected_consumed,
                        );
                        counts[if kind.ends_with("_le") { 2 } else { 3 }] += 1;
                    }
                    "varint_u64_le" | "varint_u64_be" => {
                        let res = u64::decode(&mut dec);
                        let consumed = raw.len() - dec.reader().remaining().len();
                        check_varint_res(
                            res,
                            cols[2],
                            cols[3],
                            &raw,
                            consumed,
                            expected_consumed,
                        );
                        counts[if kind.ends_with("_le") { 4 } else { 5 }] += 1;
                    }
                    "varint_usize_le" | "varint_usize_be" => {
                        let res = usize::decode(&mut dec);
                        let consumed = raw.len() - dec.reader().remaining().len();
                        check_varint_res(
                            res.map(|v| v as u64),
                            cols[2],
                            cols[3],
                            &raw,
                            consumed,
                            expected_consumed,
                        );
                        counts[if kind.ends_with("_le") { 6 } else { 7 }] += 1;
                    }
                    _ => unreachable!(),
                }
            }
            kind if kind.starts_with("decoder_") => {
                // Full DecoderImpl<SliceReader> entry points (0x5821150 / 0x5821250 / 0x5821340):
                // exercises LimitExceeded, fast-path len > 4 / len > 8 (consumed=0 on 253..=255),
                // and live GOT tail-call into 0x5822490 / 0x58225c0 / 0x5822710 (consumed=1).
                let parts: Vec<&str> = cols[1].split(':').collect();
                let has_limit: u32 = parts[0].parse().unwrap();
                let limit: u64 = parts[1].parse().unwrap();
                let init_bytes: u64 = parts[2].parse().unwrap();
                let raw = decode_hex(parts[3]);
                let detail: Vec<&str> = cols[4].split(',').collect();
                let expected_consumed: usize = detail[0].strip_prefix("consumed=").unwrap().parse().unwrap();
                let expected_claimed: u64 = detail[1].strip_prefix("claimed=").unwrap().parse().unwrap();
                let cfg = if has_limit != 0 {
                    standard().with_limit_bytes(limit)
                } else {
                    standard()
                };
                let mut dec = DecoderImpl::with_initial_bytes_read(
                    SliceReader::new(&raw),
                    cfg,
                    init_bytes,
                );
                let res = match kind {
                    "decoder_u32" => {
                        counts[8] += 1;
                        u32::decode(&mut dec).map(|v| v as u64)
                    }
                    "decoder_u64" => {
                        counts[9] += 1;
                        u64::decode(&mut dec)
                    }
                    "decoder_usize" => {
                        counts[10] += 1;
                        usize::decode(&mut dec).map(|v| v as u64)
                    }
                    _ => unreachable!(),
                };
                let consumed = raw.len() - dec.reader().remaining().len();
                check_varint_res(res, cols[2], cols[3], &raw, consumed, expected_consumed);
                assert_eq!(dec.bytes_read(), expected_claimed, "claimed bytes mismatch for {}", cols[1]);
            }
            other => panic!("unexpected vector kind {other}"),
        }
    }
    assert_eq!(counts, [13, 18, 29, 29, 37, 37, 37, 37, 10, 10, 10]);
}

fn check_varint_res(
    res: Result<u64, DecodeError>,
    status: &str,
    out: &str,
    raw: &[u8],
    consumed: usize,
    expected_consumed: usize,
) {
    assert_eq!(
        consumed, expected_consumed,
        "cursor consumed mismatch for {:02x?}",
        raw
    );
    match status {
        "ok" => {
            let expected: u64 = out.parse().unwrap();
            assert_eq!(res.unwrap(), expected, "value mismatch for {:02x?}", raw);
        }
        "err" => {
            let err = res.unwrap_err();
            if out == "LimitExceeded" {
                assert_eq!(err, DecodeError::LimitExceeded);
            } else if let Some(rest) = out.strip_prefix("UnexpectedEnd(") {
                let add: usize = rest.strip_suffix(')').unwrap().parse().unwrap();
                assert_eq!(err, DecodeError::UnexpectedEnd { additional: add });
            } else if let Some(rest) = out.strip_prefix("InvalidIntegerType(") {
                let pair: Vec<u8> = rest
                    .strip_suffix(')')
                    .unwrap()
                    .split(',')
                    .map(|s| s.parse().unwrap())
                    .collect();
                assert_eq!(
                    err,
                    DecodeError::InvalidIntegerType {
                        expected: IntegerType::from_raw(pair[0]).unwrap(),
                        found: IntegerType::from_raw(pair[1]).unwrap(),
                    }
                );
            } else {
                panic!("unexpected err encoding {out}");
            }
        }
        other => panic!("unexpected status {other}"),
    }
}

#[test]
fn signed_zigzag_and_primitive_roundtrips_match_bincode_varint_wire() {
    for cfg in [standard(), standard().with_big_endian()] {
        for v in [i16::MIN, -252, -126, -1, 0, 1, 125, 126, i16::MAX] {
            let mut buf = [0u8; 16];
            let n = encode_into_slice(v, &mut buf, cfg).unwrap();
            let (dec, used): (i16, usize) = decode_from_slice(&buf[..n], cfg).unwrap();
            assert_eq!((dec, used), (v, n));
        }
        for v in [i32::MIN, -65536, -126, -1, 0, 1, 125, 65535, i32::MAX] {
            let mut buf = [0u8; 16];
            let n = encode_into_slice(v, &mut buf, cfg).unwrap();
            let (dec, used): (i32, usize) = decode_from_slice(&buf[..n], cfg).unwrap();
            assert_eq!((dec, used), (v, n));
        }
        for v in [
            i64::MIN,
            -(1i64 << 32),
            -126,
            -1,
            0,
            1,
            125,
            1i64 << 32,
            i64::MAX,
        ] {
            let mut buf = [0u8; 16];
            let n = encode_into_slice(v, &mut buf, cfg).unwrap();
            let (dec, used): (i64, usize) = decode_from_slice(&buf[..n], cfg).unwrap();
            assert_eq!((dec, used), (v, n));
        }
        for v in [i128::MIN, -1, 0, 1, i128::MAX] {
            let mut buf = [0u8; 32];
            let n = encode_into_slice(v, &mut buf, cfg).unwrap();
            let (dec, used): (i128, usize) = decode_from_slice(&buf[..n], cfg).unwrap();
            assert_eq!((dec, used), (v, n));
        }
    }
}

#[test]
fn gossip_response_wire_covers_all_three_variants_0_1_2() {
    use bincode_fork::de::{ClientBlocksErrorWire, GossipResponseWire, GossipStatusWire};
    // Variant 0: ClientBlocks (tag 0, Ok=0 len=0; and Err=1 Pair)
    let mut d0_ok = DecoderImpl::new(SliceReader::new(&[0u8, 0, 0]), standard());
    assert!(matches!(
        GossipResponseWire::decode_with_calendar(&mut d0_ok, |_| 1).unwrap(),
        GossipResponseWire::ClientBlocks(Ok(v)) if v.is_empty()
    ));
    let mut d0_err = DecoderImpl::new(SliceReader::new(&[0u8, 1, 5, 6, 7]), standard());
    assert_eq!(
        GossipResponseWire::decode_with_calendar(&mut d0_err, |_| 1).unwrap(),
        GossipResponseWire::ClientBlocks(Err(ClientBlocksErrorWire::Pair {
            index: 5,
            fields: [6, 7],
        }))
    );
    // Variant 1: Addresses (tag 1, len=0)
    let mut d1 = DecoderImpl::new(SliceReader::new(&[1u8, 0]), standard());
    assert!(matches!(
        GossipResponseWire::decode_with_calendar(&mut d1, |_| 1).unwrap(),
        GossipResponseWire::Addresses(v) if v.is_empty()
    ));
    // Variant 2: Status (tag 2, Some=1, 4 u64 fields, Some=1 round=5)
    let mut d2 = DecoderImpl::new(SliceReader::new(&[2u8, 1, 1, 2, 3, 4, 1, 5]), standard());
    assert_eq!(
        GossipResponseWire::decode_with_calendar(&mut d2, |_| 1).unwrap(),
        GossipResponseWire::Status(Some(GossipStatusWire {
            fields: [1, 2, 3, 4],
            round: Some(5),
        }))
    );
    // Tag 3 rejected with UnexpectedVariant("GossipRpcResponse")
    let mut d3 = DecoderImpl::new(SliceReader::new(&[3u8]), standard());
    assert!(matches!(
        GossipResponseWire::decode_with_calendar(&mut d3, |_| 1),
        Err(DecodeError::UnexpectedVariant {
            type_name: "GossipRpcResponse",
            found: 3,
            ..
        })
    ));
}
