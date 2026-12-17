#[path = "../../../src/node115-bulk-record-decoder/src/triple.rs"]
mod triple;
use node115_bulk_record_decoder::Error;
use triple::decode_triple_prefix;

fn check(input: &[u8], limit: Option<u64>, initial: u64) {
    let out = decode_triple_prefix(input, limit, initial);
    let used = input.len() - out.remaining.len();
    assert!(std::ptr::eq(out.remaining, &input[used..]));
    print!("{used} {} ", out.charged);
    match out.result {
        Ok(records) => {
            for (i, record) in records.iter().enumerate() {
                let base = 1 + 3 * i as u8;
                assert_eq!(record.fields, [base as u64, (base + 1) as u64]);
                assert_eq!(record.bytes, [base + 2; 2048]);
            }
            println!("ok");
        }
        Err(Error::Limit) => println!("limit"),
        Err(Error::UnexpectedEnd { additional }) => println!("short {additional}"),
        Err(Error::Invalid {
            expected_raw,
            found_raw,
        }) => println!("bad {expected_raw} {found_raw}"),
    }
}

fn main() {
    let mut wire = Vec::new();
    for base in [1, 4, 7] {
        wire.extend([base, base + 1]);
        wire.extend([base + 2; 2048]);
    }
    for cut in 0..=wire.len() {
        check(&wire[..cut], Some(6192), 0);
    }
    wire.push(0xee);
    for budget in 0..=6192 {
        check(&wire, Some(budget), 0);
        check(&wire, Some(u64::MAX), u64::MAX - budget);
    }
    check(&wire, None, u64::MAX);
    for pos in [0, 1, 2050, 2051, 4100, 4101] {
        let saved = wire[pos];
        wire[pos] = 255;
        for left in [8, 9] {
            check(&wire[..pos + left], Some(6192), 0);
        }
        wire[pos] = saved;
    }
}
