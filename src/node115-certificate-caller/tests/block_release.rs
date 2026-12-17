use node115_certificate_caller::{AttachmentList, OwnerSnapshot, Release::*, RetainedRow};
use std::panic::{AssertUnwindSafe, catch_unwind};

#[test]
fn last_block_releases_proof_before_weak_and_list_storage() {
    let mut image = [0; 872];
    let tree = 1u64 << 63;
    for (at, value) in [
        (16, 3),
        (24, 80),
        (40, tree),
        (144, 2),
        (152, 96),
        (184, tree + 1),
        (392, 0),
        (416, tree + 1),
        (424, 1),
        (432, 112),
        (768, tree),
    ] {
        image[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
    let row = RetainedRow {
        owner: &image,
        descriptor: &[0; 50],
    };
    for mode in ["reject", "transfer", "shared", "unwind"] {
        let mut list = AttachmentList {
            data: 128,
            capacity: 1,
            entries: &[],
            pool: &mut [],
        };
        let mut owners = [16, 32].map(|address| OwnerSnapshot {
            address,
            strong: 1,
            weak: 1,
        });
        if mode == "shared" {
            owners[0].strong = 2
        }
        let mut events = vec![];
        let mut out = [0; 72];
        let result = catch_unwind(AssertUnwindSafe(|| {
            list.validate(
                &mut out,
                [0; 72],
                &mut owners,
                |buf| {
                    if mode == "unwind" {
                        panic!("validator")
                    }
                    if mode == "transfer" {
                        buf[0] = 46
                    } else {
                        assert!(!row.admit_header(buf, |_| unreachable!()));
                    }
                    Ok::<_, ()>(())
                },
                |e| row.expand_release(e, |r| events.push(r)),
            )
            .unwrap();
        }));
        assert_eq!(result.is_err(), mode == "unwind");
        if mode == "transfer" {
            assert!(events.is_empty());
            assert_eq!(out[0], 46);
            continue;
        }
        assert_eq!(out[0], if mode == "unwind" { 0 } else { 26 });
        let free = |address, size| Storage { address, size };
        let expected = [
            CertificateTree { offset: 48 },
            free(96, 208),
            free(112, 96),
            CertificateTree { offset: 776 },
        ];
        let mut all = vec![free(80, 96)];
        all.extend(expected);
        all.extend([free(16, 872), free(128, 40), free(32, 40)]);
        assert_eq!(events, &all[if mode == "shared" { 6 } else { 0 }..]);
    }
}
