use node115_three_digit_decimal::{ValueDisposition::*, write_pseudo_header};
fn main() {
    let fixture = std::fs::read(std::env::args().nth(1).unwrap()).unwrap();
    let mut names = Vec::new();
    let mut rest = fixture.as_slice();
    while !rest.is_empty() {
        let end = 2 + rest[0] as usize;
        names.push((&rest[2..end], rest[1]));
        rest = &rest[end..];
    }
    assert_eq!(names.len(), 6);
    let mut count = 0;
    let mut check = |name: &[u8]| {
        for value in [&b"204"[..], b"\xff", b""] {
            let mut out = [0xcc; 65];
            let mut expected = out;
            let mut desc = [0x33; 32];
            desc[16..24].copy_from_slice(&value.len().to_le_bytes());
            let mut action = Some(ReleaseInCaller);
            let tag = names.iter().find(|(n, _)| *n == name).map(|x| x.1);
            expected[64] = 8;
            match tag {
                None if name.is_empty() => expected[0] = 0,
                None if name[0] != 58 => {
                    expected[64] = 0xcc;
                    action = None;
                }
                None => expected[0] = 9,
                Some(7) if value == b"204" => {
                    expected[..2].copy_from_slice(&[204, 0]);
                    expected[64] = 7;
                }
                Some(3) if value == b"204" => {
                    expected[..24].fill(0x55);
                    expected[..17].fill(0);
                    expected[..4].copy_from_slice(&[9, 50, 48, 52]);
                    expected[16] = 3;
                    expected[64] = 3;
                }
                Some(3 | 7) => expected[0] = 7,
                Some(_) if value == b"\xff" => {
                    expected[0] = 7;
                    action = Some(ReleaseInTextHelper);
                }
                Some(t) => {
                    expected[..32].copy_from_slice(&desc);
                    expected[64] = t;
                    action = Some(Transferred);
                }
            }
            let actual = write_pseudo_header(
                name,
                value,
                &desc,
                [0x55; 24],
                1.try_into().unwrap(),
                &mut out,
            );
            assert_eq!((actual, out), (action, expected), "{name:?} {value:?}");
            count += 1;
        }
    };
    for &(name, _) in &names {
        for i in 0..name.len() {
            let mut variant = name.to_vec();
            for b in 0..=255 {
                variant[i] = b;
                check(&variant);
            }
        }
    }
    for len in 0..=16 {
        check(&[58; 16][..len]);
    }
    println!("matched={count} errors=0");
}
