use super::super::{InvalidZstd, decode_with_dictionary};

fn bytes(text: &str) -> Vec<u8> {
    if text == "-" {
        return Vec::new();
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn check(cases: &str) -> (usize, usize) {
    let (mut ok, mut err) = (0, 0);
    for line in cases.lines() {
        let f: Vec<_> = line.split_ascii_whitespace().collect();
        assert_eq!(f.len(), 12);
        let data = bytes(f[3]);
        let dict = bytes(f[4]);
        let limit: usize = f[5].parse().unwrap();
        let got = decode_with_dictionary(&data, limit, &dict);
        if f[6] == "ok" {
            assert_eq!(got, Ok(bytes(f[8])), "v{} {}", f[1], f[2]);
            ok += 1;
        } else {
            assert_eq!(got, Err(InvalidZstd), "v{} {}", f[1], f[2]);
            err += 1;
        }
    }
    (ok, err)
}

#[test]
fn seven_generations() {
    assert_eq!(
        check(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../research/work-items/RE-009-i3910-legacy44/cases.txt"
        ))),
        (192, 122)
    );
}
#[test]
fn expanded() {
    assert_eq!(
        check(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../research/work-items/RE-009-i3910-legacy45/extra.txt"
        ))),
        (141, 85)
    );
}
