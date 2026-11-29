use node115_twap_action_wire::{Cancel, Details, Error, Mode, Order, Trigger, cancel, order};

fn unhex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    s.as_bytes()
        .chunks_exact(2)
        .map(|v| u8::from_str_radix(core::str::from_utf8(v).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn fixed_examples_and_quantity_domain() {
    assert_eq!(
        cancel(Cancel { asset: 1, t: 2 }, Mode::Map).unwrap(),
        b"\x83\xa4type\xaatwapCancel\xa1a\x01\xa1t\x02"
    );
    let v = Order {
        asset: 1,
        b: true,
        quantity: 123456789,
        r: false,
        m: 5,
        t: true,
        details: None,
    };
    assert_eq!(
        order(v, Mode::Array).unwrap(),
        b"\x92\xa9twapOrder\x96\x01\xc3\xaa1.23456789\xc2\x05\xc3"
    );
    assert_eq!(
        order(
            Order {
                quantity: 1 << 63,
                ..v
            },
            Mode::Map
        ),
        Err(Error::QuantityDomain)
    );
}

#[test]
fn signing_preimage_action_oracle_vectors() {
    let cases = [
        (
            Order {
                asset: 7,
                b: true,
                quantity: 123456789,
                r: false,
                m: 42,
                t: true,
                details: None,
            },
            "82a474797065a9747761704f72646572a47477617086a16107a162c3a173aa312e3233343536373839a172c2a16d2aa174c3",
        ),
        (
            Order {
                asset: 0,
                b: false,
                quantity: 0,
                r: false,
                m: 0,
                t: false,
                details: None,
            },
            "82a474797065a9747761704f72646572a47477617086a16100a162c2a173a130a172c2a16d00a174c2",
        ),
        (
            Order {
                asset: u32::MAX,
                b: true,
                quantity: (1u64 << 63) - 1,
                r: true,
                m: 1u64 << 32,
                t: true,
                details: None,
            },
            "82a474797065a9747761704f72646572a47477617086a161ceffffffffa162c3a173b439323233333732303336382e3534373735383037a172c3a16dcf0000000100000000a174c3",
        ),
    ];
    for (value, expected) in cases {
        assert_eq!(order(value, Mode::Map).unwrap(), unhex(expected));
    }
}

#[test]
fn independent_object_packer_cases() {
    let mut count = 0;
    for line in include_str!("reference-vectors.txt")
        .lines()
        .filter(|x| !x.starts_with('#'))
    {
        let v: Vec<_> = line.split_whitespace().collect();
        let mode = if v[0] == "1" { Mode::Map } else { Mode::Array };
        let asset = v[2].parse().unwrap();
        let m = v[6].parse().unwrap();
        let a = unhex(v[9]);
        let b = unhex(v[11]);
        let a = core::str::from_utf8(&a).unwrap();
        let b = core::str::from_utf8(&b).unwrap();
        let details: u8 = v[8].parse().unwrap();
        let d = (details != 0).then_some(Details {
            t: (details & 1 != 0).then_some(Trigger {
                p: a,
                a: v[10] == "1",
            }),
            s: (details & 2 != 0).then_some(b),
        });
        let actual = if v[1] == "0" {
            cancel(Cancel { asset, t: m }, mode)
        } else {
            order(
                Order {
                    asset,
                    b: v[4] == "1",
                    quantity: v[3].parse().unwrap(),
                    r: v[5] == "1",
                    m,
                    t: v[7] == "1",
                    details: d,
                },
                mode,
            )
        }
        .unwrap();
        assert_eq!(actual, unhex(v[12]), "case {count}");
        count += 1;
    }
    assert_eq!(count, 6000);
}

#[test]
fn detail_string_width_boundaries() {
    for (n, marker) in [
        (31, 0xbf),
        (32, 0xd9),
        (255, 0xd9),
        (256, 0xda),
        (65535, 0xda),
        (65536, 0xdb),
    ] {
        let s = "x".repeat(n);
        let v = Order {
            asset: 0,
            b: false,
            quantity: 0,
            r: false,
            m: 0,
            t: false,
            details: Some(Details {
                t: None,
                s: Some(&s),
            }),
        };
        let bytes = order(v, Mode::Array).unwrap();
        let pos = bytes.len()
            - n
            - if n < 32 {
                1
            } else if n < 256 {
                2
            } else if n < 65536 {
                3
            } else {
                5
            };
        assert_eq!(bytes[pos], marker, "length {n}");
    }
}
