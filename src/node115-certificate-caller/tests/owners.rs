use node115_certificate_caller::{OwnerEvent::*, OwnerSnapshot, RetainedRow, adapt_retained};

fn pair() -> [OwnerSnapshot; 2] {
    [0x12345678, 0x98765430].map(|address| OwnerSnapshot {
        address,
        strong: 2,
        weak: 1,
    })
}

#[test]
fn distinct_buffers_and_all_tags() {
    for tag in 0..=255 {
        let mut record = std::array::from_fn(|i| i as u8);
        record[0] = tag;
        let mut out = [0xba; 72];
        let mut owners = pair();
        adapt_retained(&mut out, &record, &mut owners, |_| panic!());
        if tag == 46 {
            let mut expected = [0xba; 72];
            expected[0] = 46;
            expected[8..24].copy_from_slice(&[
                0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0, 0x30, 0x54, 0x76, 0x98, 0, 0, 0, 0,
            ]);
            assert_eq!(out, expected);
            assert_eq!(owners, pair());
        } else {
            assert_eq!(out, record);
            assert_eq!(owners.map(|o| (o.strong, o.weak)), [(1, 1); 2]);
        }
    }
}

#[test]
fn rejection_from_real_row_replay() {
    let mut owner = [0; 0x368];
    owner[0x188..0x190].copy_from_slice(&(1u64 << 63).to_le_bytes());
    let mut descriptor = [0; 50];
    descriptor[49] = 1;
    let row = RetainedRow {
        owner: &owner,
        descriptor: &descriptor,
    };
    let mut record = [0x71; 72];
    row.replay(
        &mut record,
        &[],
        &[],
        |_| [46; 72],
        |_| panic!(),
        |_| panic!(),
        0,
        || panic!(),
    )
    .unwrap();
    for mask in 0..16 {
        let mut owners = pair();
        for (i, o) in owners.iter_mut().enumerate() {
            o.strong = 1 + ((mask >> (i * 2)) & 1);
            o.weak = 1 + ((mask >> (i * 2 + 1)) & 1);
        }
        let mut events = vec![];
        let mut out = [0xba; 72];
        adapt_retained(&mut out, &record, &mut owners, |e| events.push(e));
        assert_eq!(out[0], 27);
        assert_eq!(out[1..], [0x71; 71]);
        let mut expected = vec![];
        for (i, o) in owners.iter().enumerate() {
            let state = match (mask >> (i * 2)) & 3 {
                0 => (0, 0),
                1 => (1, 1),
                2 => (0, 1),
                _ => (1, 2),
            };
            assert_eq!((o.strong, o.weak), state);
            if state.0 == 0 {
                expected.push(if i == 0 {
                    BlockContents
                } else {
                    AttachmentContents
                });
            }
            if state.1 == 0 {
                expected.push(Storage {
                    address: o.address,
                    size: [872, 40][i],
                });
            }
        }
        assert_eq!(events, expected);
    }
}
