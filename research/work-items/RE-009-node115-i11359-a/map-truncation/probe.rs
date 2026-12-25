// SPDX-License-Identifier: MIT
// Fresh marker, default depth. X is an injected successful child.
fn decode(input: &[u8]) -> (u8, usize, bool) {
    let mut pos = 1;
    let pairs = match input[0] {
        m @ 0x80..=0x8f => u32::from(m & 15),
        m @ (0xde | 0xdf) => {
            pos += if m == 0xde { 2 } else { 4 };
            if pos > input.len() {
                return (1, input.len(), false);
            }
            input[1..pos]
                .iter()
                .fold(0u32, |n, b| (n << 8) | u32::from(*b))
        }
        _ => panic!("outside map domain"),
    };
    let mut held = false;
    for _ in 0..pairs {
        let Some(&key) = input.get(pos) else {
            return (0, pos, held);
        };
        pos += 1;
        let recognized = match key {
            0 => true,
            1 => false,
            0xa0..=0xbf => {
                let end = pos + usize::from(key & 31);
                let Some(name) = input.get(pos..end) else {
                    return (1, pos, held);
                };
                pos = end;
                name == b"exchange"
            }
            _ => panic!("unsupported key"),
        };
        if recognized {
            if held {
                return (6, pos, true);
            }
            assert_eq!(input[pos], b'X');
            held = true;
            pos += 1;
        } else {
            assert_eq!(input.len(), pos, "only absent ignored values modeled");
            return (0, pos, held);
        }
    }
    (if held { 9 } else { 6 }, pos, false)
}
fn main() {
    let mut checks = 0;
    let mut check = |b: &[u8], want: (u8, usize, bool)| {
        let got = decode(b);
        assert_eq!(got, want, "input {b:x?}");
        println!("{b:02x?} tag={} pos={} release={}", got.0, got.1, got.2);
        checks += 1;
    };
    for header in [&[0xde, 0, 2][..], &[0xdf, 0, 0, 0, 2]] {
        for n in 1..header.len() {
            check(&header[..n], (1, n, false))
        }
    }
    for count in 0..16u8 {
        check(&[0x80 + count], (if count == 0 { 6 } else { 0 }, 1, false));
    }
    for header in [
        &[0x82][..],
        &[0xde, 0, 2],
        &[0xdf, 0, 0, 0, 2],
        &[0xdf, 255, 255, 255, 255],
    ] {
        for first in [&[][..], b"\0X"] {
            let prefix = [header, first].concat();
            let held = !first.is_empty();
            check(&prefix, (0, prefix.len(), held));
            for key in [&[1][..], b"\xa8exchangE"] {
                let case = [prefix.as_slice(), key].concat();
                check(&case, (0, case.len(), held));
            }
            for len in 1..=31u8 {
                for available in 0..len {
                    let mut case = prefix.clone();
                    case.push(0xa0 + len);
                    case.extend_from_slice(
                        &b"exchange......................."[..available as usize],
                    );
                    check(&case, (1, prefix.len() + 1, held));
                }
            }
            if held {
                let case = [prefix.as_slice(), b"\xa8exchange"].concat();
                check(&case, (6, case.len(), true));
            }
        }
    }
    for header in [
        &[0x81][..],
        &[0xde, 0, 1],
        &[0xdf, 0, 0, 0, 1],
        &[0xde, 1, 0],
        &[0xdf, 1, 0, 0, 0],
    ] {
        let case = [header, b"\0X"].concat();
        let one = header.last() == Some(&1) || header == [0x81];
        check(&case, (if one { 9 } else { 0 }, case.len(), !one));
    }
    println!("{checks} cases passed");
}
