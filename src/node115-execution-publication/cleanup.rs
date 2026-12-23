//! Normal closed-send cleanup at 0x2ca03a0. Addresses are opaque tokens.
//! Each batch stands for a complete loop, including all nested helper calls.
use super::{Queue, Record, Sent};

#[derive(Debug, PartialEq, Eq)]
pub enum Cleanup {
    /// Drain each row through 0x2447f90 using the descriptor at row + 8.
    Drain32 {
        base: u64,
        count: u64,
    },
    /// Call 0x2310be0 at first + 64*i for each element.
    Drop64 {
        first: u64,
        count: u64,
    },
    /// Drain through 0x2447f90. A zero first word selects the absent input.
    DrainInline(Option<[u64; 3]>),
    /// Call through 0x64df4a0 with third argument zero.
    Release {
        address: u64,
        bytes: u64,
    },
    /// Record-relative arguments to the two distinct opaque helpers.
    Drop38,
    Drop50,
}

impl Queue {
    /// Like send, continuing through normally returning closed-payload cleanup.
    /// The visitor receives ordered batches for valid descriptors and must
    /// complete each before returning. No native pointer is dereferenced.
    pub fn send_with_cleanup(&mut self, record: Record, mut visit: impl FnMut(Cleanup)) -> Sent {
        let payload = match self.send(record) {
            Sent::BeforeClosedPayloadDrop(payload) => payload,
            other => return other,
        };
        cleanup(&payload, &mut visit);
        self.handle_count = self.handle_count.wrapping_sub(1);
        Sent::Returned0
    }
}

fn cleanup(record: &Record, visit: &mut impl FnMut(Cleanup)) {
    use Cleanup::*;
    let word = |i: usize| u64::from_le_bytes(record[i..i + 8].try_into().unwrap());
    let inline = |i| DrainInline((word(i) != 0).then(|| [word(i), word(i + 8), word(i + 16)]));
    if word(16) != 0 {
        visit(Drain32 {
            base: word(8),
            count: word(16),
        });
    }
    if word(0) != 0 {
        visit(Release {
            address: word(8),
            bytes: word(0) << 5,
        });
    }
    if word(40) != 0 {
        visit(Drop64 {
            first: word(32).wrapping_add(8),
            count: word(40),
        });
    }
    if word(24) != 0 {
        visit(Release {
            address: word(32),
            bytes: word(24) << 6,
        });
    }
    visit(inline(0x98));
    match word(0x30) {
        0x8000_0000_0000_0000 => visit(Drop38),
        0 | 0x8000_0000_0000_0001 => (),
        n => visit(Release {
            address: word(0x38),
            bytes: n << 5,
        }),
    }
    visit(Drop50);
    visit(inline(0x68));
}

#[cfg(test)]
mod tests {
    use super::{Cleanup::*, *};

    #[test]
    fn closed_cleanup_order_and_tag_split() {
        let mut q = Queue {
            state: 1,
            handle_count: u64::MAX,
            ..Queue::default()
        };
        for (tag, extra) in [
            (0u64, None),
            (1 << 63, Some(Drop38)),
            ((1 << 63) + 1, None),
            (
                3,
                Some(Release {
                    address: 0x3000,
                    bytes: 96,
                }),
            ),
        ] {
            let mut r = [0; 176];
            for (i, v) in [4, 0x1000, 2, 5, 0x2000, 3, tag, 0x3000]
                .into_iter()
                .enumerate()
            {
                r[8 * i..8 * i + 8].copy_from_slice(&v.to_le_bytes());
            }
            r[0x98] = 7;
            r[0xa0] = 8;
            r[0xa8] = 9;
            r[0x70] = 99;
            let mut seen = vec![];
            assert_eq!(q.send_with_cleanup(r, |op| seen.push(op)), Sent::Returned0);
            let mut expected = vec![
                Drain32 {
                    base: 0x1000,
                    count: 2,
                },
                Release {
                    address: 0x1000,
                    bytes: 128,
                },
                Drop64 {
                    first: 0x2008,
                    count: 3,
                },
                Release {
                    address: 0x2000,
                    bytes: 320,
                },
                DrainInline(Some([7, 8, 9])),
            ];
            expected.extend(extra);
            expected.extend([Drop50, DrainInline(None)]);
            assert_eq!(seen, expected);
            assert_eq!((q.handle_count, q.state, q.next_ticket), (u64::MAX, 1, 0));
        }
    }

    #[test]
    fn empty_payload_and_bypass_paths() {
        let mut q = Queue {
            state: 3,
            ..Queue::default()
        };
        let mut seen = vec![];
        assert_eq!(
            q.send_with_cleanup([0; 176], |op| seen.push(op)),
            Sent::Returned0
        );
        assert_eq!(seen, [DrainInline(None), Drop50, DrainInline(None)]);
        let mut r = [0; 176];
        r[7] = 128;
        assert_eq!(
            q.send_with_cleanup(r, |_| panic!()),
            Sent::Returned5 { ticket: None }
        );
        assert_eq!(q.handle_count, 1);
        q.state = 0;
        assert_eq!(
            q.send_with_cleanup([0; 176], |_| panic!()),
            Sent::Returned5 { ticket: Some(0) }
        );
        assert_eq!(q.handle_count, 2);
    }
}
