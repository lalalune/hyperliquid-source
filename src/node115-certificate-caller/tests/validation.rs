use node115_certificate_caller::{
    Attachment, AttachmentBytes, AttachmentList, HeaderLengthMismatch, OwnerEvent::*,
    OwnerSnapshot, RetainedRow,
};
use std::panic::{AssertUnwindSafe, catch_unwind};

fn owner(address: u64, strong: u64) -> OwnerSnapshot {
    OwnerSnapshot {
        address,
        strong,
        weak: 1,
    }
}

#[test]
fn retained_validation_transfers_or_destroys_shared_entries() {
    let hex = include_str!("attachments.txt")
        .split_whitespace()
        .nth(1)
        .unwrap();
    let hash = std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap());
    for mode in ["transfer", "corrupt", "missing", "unwind", "snapshot"] {
        let mut block = [0; 0x368];
        block[0x20..0x28].copy_from_slice(&2u64.to_le_bytes());
        block[0x188..0x190].copy_from_slice(&(1u64 << 63).to_le_bytes());
        let mut descriptor = [0; 50];
        descriptor[49] = u8::from(mode == "missing");
        let row = RetainedRow {
            owner: &block,
            descriptor: &descriptor,
        };
        let mut entries = [hash; 2].map(|digest| Attachment { digest, bytes: &[] });
        if mode == "corrupt" {
            entries[1].digest[31] ^= 1;
        }
        let mut owners = [owner(8, 1), owner(16, 1)];
        let mut pool = [AttachmentBytes {
            owner: owner(24, 2),
            data: 32,
            capacity: 0,
        }];
        let mut list = AttachmentList {
            data: 48,
            capacity: 2,
            entries: &[0, 0],
            pool: &mut pool,
        };
        let mut events = vec![];
        let mut out = [0xab; 72];
        let header = [hash; 2];
        let result = catch_unwind(AssertUnwindSafe(|| {
            list.validate(
                &mut out,
                [0xcd; 72],
                &mut owners,
                |scratch| {
                    row.replay(
                        scratch,
                        if mode == "snapshot" { &[] } else { &header },
                        &entries,
                        |_| {
                            if mode == "unwind" {
                                panic!("validator")
                            }
                            [46; 72]
                        },
                        |_| panic!(),
                        |_| panic!(),
                        0,
                        || panic!(),
                    )
                },
                |event| events.push(event),
            )
        }));
        let mut expected = [0xab; 72];
        if mode == "unwind" {
            assert_eq!(
                result.unwrap_err().downcast_ref::<&str>(),
                Some(&"validator")
            );
        } else if mode == "snapshot" {
            assert_eq!(result.unwrap(), Err(HeaderLengthMismatch));
        } else {
            result.unwrap().unwrap();
            match mode {
                "transfer" => {
                    expected[0] = 46;
                    expected[8..16].copy_from_slice(&8u64.to_le_bytes());
                    expected[16..24].copy_from_slice(&16u64.to_le_bytes());
                }
                "missing" => {
                    expected = [0xcd; 72];
                    expected[0] = 27;
                }
                _ => {
                    expected = [0xcd; 72];
                    expected[0] = 24;
                    expected[1..33].copy_from_slice(&entries[1].digest);
                }
            }
        }
        assert_eq!(out, expected);
        if matches!(mode, "snapshot" | "transfer") {
            assert!(events.is_empty());
            assert_eq!(owners, [owner(8, 1), owner(16, 1)]);
            assert_eq!(pool[0].owner, owner(24, 2));
        } else {
            assert_eq!(
                events,
                [
                    BlockContents,
                    Storage {
                        address: 8,
                        size: 872
                    },
                    Storage {
                        address: 24,
                        size: 40
                    },
                    Storage {
                        address: 48,
                        size: 80
                    },
                    Storage {
                        address: 16,
                        size: 40
                    }
                ]
            );
            assert_eq!(pool[0].owner.strong, 0);
        }
    }
}
