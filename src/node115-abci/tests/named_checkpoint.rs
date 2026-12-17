use node115_abci::state::named_checkpoint::{CheckpointField, encode_named_checkpoint};

const EXPECTED: &[u8] = include_bytes!(
    "../../../research/work-items/RE-009-node115-abci-closure/named-checkpoint/index-values.rmp"
);

#[test]
fn both_layouts_have_the_same_named_envelope() {
    let mut next = 0;
    let mut msc = Vec::new();
    let result = encode_named_checkpoint(|field, buf| {
        let (index, key) = match field {
            CheckpointField::Locus { index, key } => (index, key),
            CheckpointField::Exchange { slot, key } => (slot + 15, key),
        };
        assert_eq!(next, index);
        assert!(buf.ends_with(key.as_bytes()));
        if key == "msc" {
            msc.push(index);
        }
        next += 1;
        buf.push(index as u8);
        Ok::<(), ()>(())
    });
    assert_eq!(next, 74);
    assert_eq!(msc, [15, 73]);
    assert_eq!(result.unwrap(), EXPECTED);
}

#[test]
fn stops_at_the_first_failing_child_even_after_partial_output() {
    for fail in 0..74 {
        let mut calls = 0;
        let result = encode_named_checkpoint(|_, out| {
            out.push(0xc0);
            calls += 1;
            if calls == fail + 1 {
                return Err(fail);
            }
            Ok(())
        });
        assert_eq!(result, Err(fail));
        assert_eq!(calls, fail + 1);
    }
}

use node115_abci::state::named_checkpoint::{CompactEncodeError, encode_compact_checkpoint};

const FLAGS: [(usize, &str); 5] = [
    (0xb98, "pdl"),
    (0x42ac, "spot_disabled"),
    (0x42ad, "evm_enabled"),
    (0x42ae, "hip3_no_cross"),
    (0x42af, "dex_abstraction_enabled"),
];

#[test]
fn compact_values_are_independent_across_packed_bytes() {
    let names: &[&[u8]] = &[b"\xa5Local", b"\xa7Sandbox", b"\xa7Testnet", b"\xa7Mainnet"];
    let modes: &[&[u8]] = &[b"\xa8disabled", b"\xaareduceOnly", b"\xa7enabled"];
    for (chain, name) in names.iter().enumerate() {
        for (mode, hcm) in modes.iter().enumerate() {
            for mask in 0u8..32 {
                let mut image = [0xff; 0x42c8];
                image[0xb9a] = chain as u8;
                image[0xb99] = mode as u8;
                for (i, (at, _)) in FLAGS.iter().enumerate() {
                    image[*at] = (mask >> i) & 1;
                }
                let mut calls = 0;
                let wire = encode_compact_checkpoint(&image, |_, out| {
                    calls += 1;
                    out.push(0xc0);
                    Ok::<(), ()>(())
                })
                .unwrap();
                assert_eq!(calls, 67);
                let check = |key: &str, value: &[u8]| {
                    let mut pair = vec![0xa0 + key.len() as u8];
                    pair.extend_from_slice(key.as_bytes());
                    pair.extend_from_slice(value);
                    assert!(wire.windows(pair.len()).any(|w| w == pair), "{key}");
                };
                check("chn", name);
                check("hcm", hcm);
                for (i, (_, key)) in FLAGS.iter().enumerate() {
                    check(key, &[if mask & (1 << i) == 0 { 0xc2 } else { 0xc3 }]);
                }
            }
        }
    }
}

#[test]
fn compact_bad_tags_and_earlier_child_errors() {
    for (at, key, limit) in FLAGS
        .map(|(at, key)| (at, key, 2))
        .into_iter()
        .chain([(0xb9a, "chn", 4), (0xb99, "hcm", 3)])
    {
        for value in [limit, 255] {
            let mut image = [0; 0x42c8];
            image[at] = value;
            let result = encode_compact_checkpoint(&image, |_, out| {
                out.push(0xc0);
                Ok::<(), ()>(())
            });
            let Err(CompactEncodeError::InvalidTag {
                field,
                value: actual,
            }) = result
            else {
                panic!("accepted {key} = {value}")
            };
            assert_eq!(actual, value);
            match field {
                CheckpointField::Locus { key: k, .. }
                | CheckpointField::Exchange { key: k, .. } => assert_eq!(k, key),
            }
            assert_eq!(
                encode_compact_checkpoint(&image, |_, _| Err(42)),
                Err(CompactEncodeError::Child(42))
            );
        }
    }
}
