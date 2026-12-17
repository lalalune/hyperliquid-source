use node115_certificate_caller::RetainedRow;

#[test]
fn retained_header_records() {
    for (base, direct, extra) in [
        (0x30, true, true),
        (0x28, false, false),
        (0xb8, false, true),
    ] {
        let mut owner = [0x55; 0x368];
        let absent = 0x8000_0000_0000_0001u64.to_le_bytes();
        if direct {
            owner[40..48].copy_from_slice(&absent);
        }
        if !extra {
            owner[184..192].copy_from_slice(&absent);
        }
        let round = (u64::MAX - 3).to_le_bytes();
        owner[base + 48..base + 56].copy_from_slice(&round);
        let hash = std::array::from_fn::<_, 32, _>(|i| i as u8);
        owner[base + 72..base + 104].copy_from_slice(&hash);
        let mut desc = [0xfe; 50];
        let reject = |d: &[u8; 50]| {
            let mut out = [0xca; 72];
            assert!(
                !(RetainedRow {
                    owner: &owner,
                    descriptor: d
                })
                .admit_header(&mut out, |_| panic!())
            );
            out
        };
        let mut expected = [0xca; 72];
        expected[0] = 26;
        assert_eq!(reject(&desc), expected);
        desc[49] = 0xff;
        expected[0] = 22;
        expected[8..16].copy_from_slice(&round);
        expected[16..24].copy_from_slice(&desc[..8]);
        assert_eq!(reject(&desc), expected);
        desc[..8].copy_from_slice(&round);
        desc[16] = 0xff;
        desc[17..49].copy_from_slice(&hash);
        for i in 17..49 {
            desc[i] ^= 1;
            let mut mismatch = [0xca; 72];
            mismatch[0] = 23;
            mismatch[1..33].copy_from_slice(&hash);
            mismatch[33..65].copy_from_slice(&desc[17..49]);
            assert_eq!(reject(&desc), mismatch);
            desc[i] ^= 1;
        }
        for tag in 0..=255 {
            let mut out = [0xca; 72];
            let mut record = std::array::from_fn(|i| i as u8);
            record[0] = tag;
            let row = RetainedRow {
                owner: &owner,
                descriptor: &desc,
            };
            assert_eq!(
                row.admit_header(&mut out, |block| {
                    assert!(std::ptr::eq(block, &owner[16..0x188]));
                    record
                }),
                tag == 46
            );
            assert_eq!(out, if tag == 46 { [0xca; 72] } else { record });
        }
        desc[16] = 0xfe;
        desc[17] ^= 1;
        assert!(
            (RetainedRow {
                owner: &owner,
                descriptor: &desc
            })
            .admit_header(&mut [0; 72], |_| [46; 72])
        );
    }
}
