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

fn main() {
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
                        let status = variant(&Native::from(b), &mut s);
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
