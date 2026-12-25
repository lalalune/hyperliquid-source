// Static branch model using immediates from the reviewed FDE excerpts.
use node115_signed_action_four_field::delayed_json::{read_sequence, Error};

fn imm(pc: &str, size: usize) -> u64 {
    let line = include_str!("target.txt")
        .lines()
        .find(|l| l.starts_with(pc))
        .unwrap();
    let bytes = line.split_whitespace().nth(1).unwrap();
    (0..size).fold(0, |v, n| {
        let end = bytes.len() - 2 * (size - 1 - n);
        v | (u64::from_str_radix(&bytes[end - 2..end], 16).unwrap() << (8 * n))
    })
}

fn main() {
    let mut total = 0;
    for last in [false, true] {
        let mask = imm(if last { "1d77d0e" } else { "1dbe725" }, 8);
        let close = imm(if last { "1d77d9e" } else { "1dbe77d" }, 1);
        let comma = imm(if last { "1d77d53" } else { "1dbe799" }, 1);
        let eof = imm(if last { "1d77d3e" } else { "1dbe756" }, 4);
        let trailing = imm(if last { "1d77db9" } else { "1dbe817" }, 4);
        let other = imm(if last { "1d77dce" } else { "1dbe809" }, 4);
        let comma_eof = imm(if last { "1d77dce" } else { "1dbe7e0" }, 4);
        for after_comma in [false, true] {
            for byte in 0..=255u64 {
                let mut input = if last {
                    b"0,0,0,0,0,0".to_vec()
                } else {
                    vec![b'0']
                };
                if after_comma {
                    input.push(comma as u8);
                }
                input.push(byte as u8);
                let white = byte <= 32 && mask & (1 << byte) != 0;
                // Codes 100 and 101 denote length one and entry into child two.
                let want = if after_comma {
                    if white {
                        comma_eof
                    } else if byte == close {
                        trailing
                    } else if last {
                        other
                    } else {
                        101
                    }
                } else if white {
                    eof
                } else if byte == comma {
                    comma_eof
                } else if byte == close {
                    if last {
                        0
                    } else {
                        100
                    }
                } else {
                    other
                };
                let got = match read_sequence(
                    &input,
                    |_, s| if s.len() == 1 { Err(()) } else { Ok(1) },
                ) {
                    Ok([]) => 0,
                    Err(Error::Syntax(code)) => code as u64,
                    Err(Error::InvalidLength(1)) => 100,
                    Err(Error::Child(_, ())) => 101,
                    x => panic!("{x:?}"),
                };
                assert_eq!(
                    want, got,
                    "last={last} after_comma={after_comma} byte={byte}"
                );
                total += 1;
            }
        }
    }
    println!("delimiter_cases={total} mismatches=0");
}
