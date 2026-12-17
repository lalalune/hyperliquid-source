use action_wire::{
    rmp_signable::DelayedActionRecord,
    user::{BorrowedWrite, ContainerMode, DataMode, DelayedWrite},
};
use variant::{key, variant, Native, Serializer};

fn decode(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

// Only read the tag on success. Both error branches initialize all words.
fn words(status: variant::Status) -> [u64; 3] {
    unsafe {
        let tag = status[0].assume_init();
        if tag == (1 << 63) + 4 {
            [tag, 0, 0]
        } else {
            status.map(|x| x.assume_init())
        }
    }
}

fn main() {
    let mut count = 0;
    for row in include_str!("target.log")
        .lines()
        .filter(|r| r.starts_with("case "))
    {
        let r: Vec<_> = row.split_whitespace().collect();
        let mut buf = b"XYZ".to_vec();
        let kind = r[2].parse().unwrap();
        let mut s = Serializer {
            out: &mut buf,
            reserved: [0; 2],
            human: false,
            named: false,
            kind,
            fail: if kind == 2 { usize::MAX } else { 3 },
        };
        let mut actual = words(variant::address(
            &mut s,
            r[1],
            &decode(r[3]).try_into().unwrap(),
        ));
        if actual[0] == (1 << 63) + 2 {
            assert_eq!(actual[2], 14);
            // The tuple diagnostic is a static literal in address.rs.
            assert_eq!(
                unsafe { std::slice::from_raw_parts(actual[1] as *const u8, 14) },
                b"expected tuple"
            );
            actual[1] = 0x5f3c3c;
        }
        let expected = decode(r[4]);
        assert_eq!(
            actual.map(u64::to_le_bytes).concat()[..expected.len()],
            expected
        );
        assert_eq!(buf, decode(r[5]));
        count += 1;
    }
    assert_eq!(count, 54);
    println!("54 Address cases passed");
    let mut counts = (0, 0);
    for record in include_str!("../broadcaster-nested-errors/target.log")
        .split("\nwire ")
        .skip(1)
    {
        let mut lines = record.lines();
        let header: Vec<_> = lines.next().unwrap().split_whitespace().collect();
        let flags: u8 = header[0].parse().unwrap();
        let wire = decode(header[1]);
        let named = flags & 1 != 0;
        let human = flags & 2 != 0;
        let mode = if named {
            ContainerMode::Map
        } else {
            ContainerMode::Array
        };
        let data = if human {
            DataMode::Hex
        } else {
            DataMode::Binary
        };
        let record = DelayedActionRecord::decode(&wire[3..], data).unwrap();
        for (index, line) in std::iter::once("").chain(lines).enumerate() {
            let row: Vec<_> = line.split_whitespace().collect();
            let (fail, expected) = if index == 0 {
                counts.0 += 1;
                (usize::MAX, decode(header[2]))
            } else {
                counts.1 += 1;
                (row[3].parse().unwrap(), decode(row[4]))
            };
            let mut out = b"XYZ".to_vec();
            let mut result = None;
            record
                .try_append_borrowed(&mut out, mode, |buf, call| {
                    if let BorrowedWrite::Field(DelayedWrite::Broadcaster(b)) = call {
                        let mut s = Serializer {
                            out: buf,
                            reserved: [0; 2],
                            human,
                            named,
                            fail,
                            kind: (index.wrapping_sub(1) % 2) as u64,
                        };
                        if named {
                            let (k, e) = key(&mut s, "broadcaster");
                            if k != 2 {
                                result = Some([1 << 63, k, e]);
                                return Err(());
                            }
                        }
                        let status = words(variant(&Native::from(b), &mut s));
                        result = Some(status);
                        if status[0] == 1 << 63 {
                            return Err(());
                        }
                    } else {
                        call.append(buf, mode, data);
                    }
                    Ok(())
                })
                .map(|r| assert_eq!(r.is_err(), index != 0))
                .unwrap();
            assert_eq!(out, wire[..fail.min(wire.len())]);
            let actual: Vec<_> = result
                .unwrap()
                .iter()
                .flat_map(|word| word.to_le_bytes())
                .collect();
            assert_eq!(actual[..expected.len()], expected);
        }
    }
    assert_eq!(counts, (32, 224));
    println!("32 successes, 32 outer key errors, 192 variant errors passed");
}
