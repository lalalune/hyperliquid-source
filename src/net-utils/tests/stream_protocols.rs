use bincode_fork::{ByteVec, DecodeError, decode_from_slice, encode_to_vec, standard};
use net_utils::gossip::greeting_encoder::{self, Detail, FixedPart, Greeting, SigMap, SigRow};
use net_utils::{
    AbciStreamGreeting, EvmKvsMsg, GreetingFixedPart, GreetingHash, WireSignature, read_bincode_frame,
    write_bincode_frame,
};
use std::io::Cursor;

#[test]
fn abci_stream_greeting_matches_node115_greeting_encoder_byte_for_byte() {
    let raw_sig = [0x11u8; 65];
    let wire_sig = WireSignature::from_bytes(raw_sig);
    assert_eq!(wire_sig.to_bytes(), raw_sig);

    // 1. Kind0 with Signatures
    let g_sig = AbciStreamGreeting::Kind0 {
        blob: ByteVec(vec![1, 2, 3, 4]),
        height: 42_000,
        hash: Box::new(GreetingHash::Signatures {
            first: [0xaa; 32],
            left: vec![wire_sig],
            right: vec![],
            last: [0xbb; 32],
        }),
    };
    let compat_sig = Greeting::Kind0 {
        blob: vec![1, 2, 3, 4],
        at_98: 42_000,
        detail: Box::new(Detail::Signatures {
            first: [0xaa; 32],
            left: vec![raw_sig],
            right: vec![],
            last: [0xbb; 32],
        }),
    };
    let bytes = encode_to_vec(&g_sig, standard()).unwrap();
    let compat_bytes = greeting_encoder::encode(&compat_sig).unwrap();
    assert_eq!(bytes, compat_bytes);
    let (decoded, used) = decode_from_slice::<AbciStreamGreeting>(&bytes, standard()).unwrap();
    assert_eq!(decoded, g_sig);
    assert_eq!(used, bytes.len());

    // 2. Kind0 with Maps
    let addr = [0x33u8; 20];
    let g_map = AbciStreamGreeting::Kind0 {
        blob: ByteVec(vec![]),
        height: 7,
        hash: Box::new(GreetingHash::Maps {
            first: [0x10; 32],
            left: vec![(addr, wire_sig)],
            right: vec![],
            last: [0x20; 32],
        }),
    };
    let sig_map = SigMap::tree(vec![SigRow {
        key: addr,
        sig: raw_sig,
    }]);
    let empty_map = SigMap::empty_ring();
    let compat_map = Greeting::Kind0 {
        blob: vec![],
        at_98: 7,
        detail: Box::new(Detail::Maps {
            first: [0x10; 32],
            left: sig_map,
            right: empty_map,
            last: [0x20; 32],
        }),
    };
    let map_bytes = encode_to_vec(&g_map, standard()).unwrap();
    assert_eq!(map_bytes, greeting_encoder::encode(&compat_map).unwrap());
    assert_eq!(
        decode_from_slice::<AbciStreamGreeting>(&map_bytes, standard()).unwrap().0,
        g_map
    );

    // 3. Kind0 with Fixed([FixedPart; 3])
    let part = GreetingFixedPart {
        field0: 100,
        field1: 200,
        bytes: [0x5a; 2048],
    };
    let g_fixed = AbciStreamGreeting::Kind0 {
        blob: ByteVec(b"chk".to_vec()),
        height: 999,
        hash: Box::new(GreetingHash::Fixed(Box::new([
            part.clone(),
            part.clone(),
            part,
        ]))),
    };
    let cpart = FixedPart {
        at_800: 100,
        at_808: 200,
        bytes: [0x5a; 2048],
    };
    let compat_fixed = Greeting::Kind0 {
        blob: b"chk".to_vec(),
        at_98: 999,
        detail: Box::new(Detail::Fixed(Box::new([
            cpart.clone(),
            cpart.clone(),
            cpart,
        ]))),
    };
    let fixed_bytes = encode_to_vec(&g_fixed, standard()).unwrap();
    assert_eq!(fixed_bytes, greeting_encoder::encode(&compat_fixed).unwrap());
    assert_eq!(
        decode_from_slice::<AbciStreamGreeting>(&fixed_bytes, standard()).unwrap().0,
        g_fixed
    );

    // 4. Kind1..Kind5 + InvalidBytesLength guard + UnexpectedVariant guard
    for (g, cg) in [
        (
            AbciStreamGreeting::Kind1 {
                field0: 1,
                field1: 500,
                field2: 100_000,
            },
            Greeting::Kind1 {
                at_18: 1,
                at_8: 500,
                at_10: 100_000,
            },
        ),
        (AbciStreamGreeting::Kind2, Greeting::Kind2),
        (AbciStreamGreeting::Kind3, Greeting::Kind3),
        (AbciStreamGreeting::Kind4, Greeting::Kind4),
        (AbciStreamGreeting::Kind5, Greeting::Kind5),
    ] {
        let w = encode_to_vec(&g, standard()).unwrap();
        assert_eq!(w, greeting_encoder::encode(&cg).unwrap());
        assert_eq!(decode_from_slice::<AbciStreamGreeting>(&w, standard()).unwrap().0, g);
    }

    // Truncated Kind0 blob triggers Hyperliquid fork tag 1 (InvalidBytesLength)
    let trunc_blob = [0u8, 200, 1, 2, 3]; // variant 0, blob len=200, only 3 bytes remaining
    assert_eq!(
        decode_from_slice::<AbciStreamGreeting>(&trunc_blob, standard()).unwrap_err(),
        DecodeError::InvalidBytesLength
    );

    // Unknown variant 6 triggers UnexpectedVariant (tag 5)
    let bad_var = decode_from_slice::<AbciStreamGreeting>(&[6], standard()).unwrap_err();
    assert_eq!(bad_var.tag(), 5);
}

#[test]
fn evm_kvs_msg_uncompressed_port_3998_stream_roundtrip_and_controls() {
    let batch = EvmKvsMsg::Batch(vec![
        (ByteVec(b"k1".to_vec()), ByteVec(vec![0xee; 2048])),
        (ByteVec(b"k2".to_vec()), ByteVec(b"v2".to_vec())),
    ]);
    let mut wire = Vec::new();
    // Port 3998 (EvmKvs) MUST NOT compress even when payload > 1025 bytes
    let (_, compressed1) = write_bincode_frame(&mut wire, &batch, 3998).unwrap();
    let (_, compressed2) = write_bincode_frame(&mut wire, &EvmKvsMsg::Done, 3998).unwrap();
    assert!(!compressed1);
    assert!(!compressed2);

    let mut cur = Cursor::new(wire);
    let m1: EvmKvsMsg = read_bincode_frame(&mut cur, 1_000_000, 1_000_000, Some(1_000_000)).unwrap();
    let m2: EvmKvsMsg = read_bincode_frame(&mut cur, 1_000_000, 1_000_000, Some(1_000_000)).unwrap();
    assert_eq!(m1, batch);
    assert_eq!(m2, EvmKvsMsg::Done);

    // Corruption controls: variant 2 rejected as UnexpectedVariant; truncated value rejected as InvalidBytesLength
    assert_eq!(
        decode_from_slice::<EvmKvsMsg>(&[2], standard()).unwrap_err().tag(),
        5
    );
    assert_eq!(
        decode_from_slice::<EvmKvsMsg>(&[0, 1, 2, b'a', b'b', 50, 1, 2], standard()).unwrap_err(),
        DecodeError::InvalidBytesLength
    );
}

#[test]
fn evm_batch_reserves_32_bytes_per_row_and_refunds_before_decoding_each_pair() {
    // 0x232c181 reserves count << 5 in addition to the u32 tag and usize count.
    let decode =
        |bytes: &[u8], n| decode_from_slice::<EvmKvsMsg>(bytes, standard().with_limit_bytes(n));
    let one = [0, 1, 0, 0];
    assert_eq!(decode(&one, 43), Err(DecodeError::LimitExceeded));
    assert_eq!(
        decode(&one, 44),
        Ok((
            EvmKvsMsg::Batch(vec![(ByteVec(vec![]), ByteVec(vec![]))]),
            4
        ))
    );
    // First key and value cost 8 + 17 + 8. The second descriptor
    // remains charged until the next iteration at 0x232c260.
    let mut two = vec![0, 2, 17];
    two.extend([9; 17]);
    two.extend([0, 0, 0]);
    assert_eq!(decode(&two, 76), Err(DecodeError::LimitExceeded));
    assert_eq!(decode(&two, 77).unwrap().1, two.len());
    assert_eq!(decode(&[0, 1], 43), Err(DecodeError::LimitExceeded));
    assert_eq!(
        decode(&[0, 1], 44),
        Err(DecodeError::UnexpectedEnd { additional: 1 })
    );
    let mut overflow = vec![0, 253];
    overflow.extend((1u64 << 59).to_le_bytes());
    assert_eq!(decode(&overflow, u64::MAX), Err(DecodeError::LimitExceeded));
}

#[test]
fn abci_map_frame_keeps_wire_extent_separate_from_row_reservation() {
    // Kind0, empty blob, height 7, Maps, first hash, left count 1025.
    let mut payload = vec![0, 0, 7, 1];
    payload.extend([0xaa; 32]);
    payload.extend([251, 1, 4]);
    for id in 0..1025u16 {
        payload.extend([0; 18]);
        payload.extend(id.to_be_bytes());
        payload.extend([1, 2, 3, 4, 5, 6, 7, 8, 0]);
    }
    payload.push(1);
    payload.extend([0xbb; 20]);
    payload.extend([8, 7, 6, 5, 4, 3, 2, 1, 1]);
    payload.extend([0xcc; 32]);
    assert_eq!(payload.len(), 29_826);

    // Two u32 tags, blob length, height, first hash, left length, then 96 per row.
    let budget = 64 + 1025 * 96;
    assert_eq!(
        decode_from_slice::<AbciStreamGreeting>(&payload, standard().with_limit_bytes(budget - 1)),
        Err(DecodeError::LimitExceeded)
    );
    let mut wire = (payload.len() as u32).to_be_bytes().to_vec();
    wire.push(0);
    wire.extend(payload);
    wire.extend([0, 0, 0, 1, 0, 5]); // separate Kind5 frame
    let mut input = Cursor::new(wire);
    let greeting =
        read_bincode_frame::<_, AbciStreamGreeting>(&mut input, 29_826, 29_826, Some(budget))
            .unwrap();
    assert_eq!(input.position(), 29_831);
    assert_eq!(
        read_bincode_frame::<_, AbciStreamGreeting>(&mut input, 1, 1, Some(4)).unwrap(),
        AbciStreamGreeting::Kind5
    );
    let AbciStreamGreeting::Kind0 { hash, .. } = greeting else {
        panic!("expected Kind0")
    };
    let GreetingHash::Maps {
        left, right, last, ..
    } = *hash
    else {
        panic!("expected Maps")
    };
    assert_eq!(left.len(), 1025);
    assert_eq!(&left[1024].0[18..], &[4, 0]);
    assert_eq!(left[1024].1.limbs, [1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(right.len(), 1);
    assert_eq!(right[0].1.recovery, 1);
    assert_eq!(last, [0xcc; 32]);
    // Both #115 collectors start with min(count, 0x2aaa) slots.
    assert_eq!(left.capacity(), 1025);
}

#[test]
fn abci_map_counts_use_the_vector_marker_and_cursor_rules() {
    use bincode_fork::{Decode, DecoderImpl, IntegerType, SliceReader};

    for right in [false, true] {
        for (remaining, expected) in [(8, IntegerType::U64), (9, IntegerType::U32)] {
            let mut payload = vec![0, 0, 7, 1];
            payload.extend([0; 32]);
            if right {
                payload.push(0); // empty left map
            }
            payload.extend_from_slice(&[255; 9][..remaining]);
            let mut decoder = DecoderImpl::new(SliceReader::new(&payload), standard());
            assert_eq!(
                AbciStreamGreeting::decode(&mut decoder),
                Err(DecodeError::InvalidIntegerType {
                    expected,
                    found: IntegerType::Reserved,
                })
            );
            assert_eq!(
                decoder.reader().remaining().len(),
                if remaining == 8 { 7 } else { 9 }
            );
        }
    }
}

#[test]
fn abci_map_row_charges_each_four_limb_group_before_reading_it() {
    use bincode_fork::{Decode, DecoderImpl, SliceReader};

    let mut payload = vec![0, 0, 7, 1];
    payload.extend([0; 32]);
    payload.push(1);
    payload.extend([0; 20]);
    // The 96-byte reservation is refunded before the address and signature.
    for (words, charge) in [(0, 32), (4, 64), (8, 65)] {
        let mut decoder =
            DecoderImpl::new(SliceReader::new(&payload), standard().with_limit_bytes(160));
        assert_eq!(
            AbciStreamGreeting::decode(&mut decoder),
            Err(DecodeError::UnexpectedEnd { additional: 1 })
        );
        assert_eq!(decoder.bytes_read(), 64 + 20 + charge, "{words} limbs");
        payload.extend([1; 4]);
    }
}

#[test]
fn abci_fixed_words_report_usize_at_the_slice_boundary() {
    use bincode_fork::{Decode, DecoderImpl, IntegerType, SliceReader};

    // Kind0, empty blob, height, Fixed. The prefix costs 4 + 8 + 8 + 4.
    for (prefix, charge) in [(&[0, 0, 7, 2][..], 32), (&[0, 0, 7, 2, 1][..], 40)] {
        for (marker, found) in [(254, IntegerType::U128), (255, IntegerType::Reserved)] {
            for (available, left) in [(8, 7), (9, 9)] {
                let mut payload = prefix.to_vec();
                payload.resize(prefix.len() + available, marker);
                let mut decoder = DecoderImpl::new(
                    SliceReader::new(&payload),
                    standard().with_limit_bytes(charge),
                );
                assert_eq!(
                    AbciStreamGreeting::decode(&mut decoder),
                    Err(DecodeError::InvalidIntegerType {
                        expected: IntegerType::Usize,
                        found,
                    })
                );
                assert_eq!(decoder.bytes_read(), charge);
                assert_eq!(decoder.reader().remaining().len(), left);
            }
        }
    }
}

#[test]
fn abci_fixed_last_word_checks_budget_before_marker_inside_one_frame() {
    use bincode_fork::IntegerType;
    use net_utils::TcpError;

    let mut payload = vec![0, 0, 7, 2];
    payload.extend([0; 2 * (2 + 2048)]); // two complete records
    payload.extend([1, 255]); // third record ends with a reserved marker
    let len = payload.len() as u64;
    let mut wire = (len as u32).to_be_bytes().to_vec();
    wire.push(0);
    wire.extend(payload);
    wire.extend([0, 0, 0, 1, 0, 5]);

    let charge = 24 + 2 * 2064 + 16;
    for (limit, expected) in [
        (charge - 1, DecodeError::LimitExceeded),
        (
            charge,
            DecodeError::InvalidIntegerType {
                expected: IntegerType::Usize,
                found: IntegerType::Reserved,
            },
        ),
    ] {
        let mut input = Cursor::new(&wire);
        let result = read_bincode_frame::<_, AbciStreamGreeting>(&mut input, len, len, Some(limit));
        let Err(TcpError::BincodeDecode(error)) = result else {
            panic!("expected decoder failure at limit {limit}")
        };
        assert_eq!(error, expected);
        assert_eq!(input.position(), 5 + len);
        assert_eq!(
            read_bincode_frame::<_, AbciStreamGreeting>(&mut input, 1, 1, Some(4)).unwrap(),
            AbciStreamGreeting::Kind5
        );
    }
}
