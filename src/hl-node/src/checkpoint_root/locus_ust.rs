//! Locus child 4 `ust` at Locus +0x968: descriptor 0x6479420 (72 bytes),
//! visitor 0x46a4900, packet RE-009-i11359-compact-locus-ust. The table
//! has the `uac` layout (same constructor 0x46a0fb0, same runner 0x41adc70)
//! with 0x60-byte rows: Address key at +0x48, 64-byte value at +0x8
//! (descriptor 0x6493458, visitor 0x4307310). The value visitor creates
//! and visits its ten children itself; every row writes into the same ten
//! destinations, so each leaf is one stream.
use super::{Stream, group};
use node115_abci::abci_hash::{ReductionNode, blake3_hash};
use std::collections::{BTreeMap, BTreeSet};

/// Offset of `ust` from the Locus base (captures.tsv row 0.4).
pub(super) const UST: usize = 0x968;
/// Descriptor 0x6479420 size.
pub(super) const UST_LEN: usize = 0x48;
/// Table words read by 0x46a4900 (as in 0x46a5870).
const ROWS: usize = 0x8;
const LEN: usize = 0x10;
const COUNT: usize = 0x30;
/// Dense row: value at +0x8, Address key at +0x48.
const ROW: usize = 0x60;
const VALUE: usize = 0x8;
const KEY: usize = 0x48;
/// 0x4307310 qword children in visit order: 0 (+0), 1 (+8), 2 (+0x10),
/// 3 (+0x18), 5 (+0x20), 7 (+0x28). All reach writer 0x14199b0.
const QWORDS: [(usize, usize); 6] = [(0, 0), (1, 0x8), (2, 0x10), (3, 0x18), (5, 0x20), (7, 0x28)];
/// Child 4: clock (0x6482708, 0x3d5e950).
const CLOCK: usize = 0x30;
/// Child 6: stored byte (0x64828a0, 0x1419d40).
const FLAG: usize = 0x3e;
/// Child 8: five-arm enum byte (0x6483a08, 0x3bcca10) into a one-child node.
const KIND: usize = 0x3c;
const KINDS: u8 = 5;
/// Child 9: optional two-state byte (0x6484a88, 0x4513b70); 2 is None.
const OPTION: usize = 0x3d;
const NONE: u8 = 2;

fn word(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

/// The ten destinations of 0x4307310, shared by every row.
struct Values {
    qwords: [Stream; 6],
    clock: Stream,
    flag: Stream,
    kind: Stream,
    payload: Stream,
    tags: Stream,
}

impl Values {
    fn new() -> Self {
        Self {
            qwords: std::array::from_fn(|_| Stream::new()),
            clock: Stream::new(),
            flag: Stream::new(),
            kind: Stream::new(),
            payload: Stream::new(),
            tags: Stream::new(),
        }
    }

    /// Local admission, not a claim about the native visitors: the flag is
    /// 0 or 1, the enum byte below 5 and the option byte at most 2.
    fn value(&mut self, v: &[u8]) -> Option<()> {
        let (flag, kind, option) = (v[FLAG], v[KIND], v[OPTION]);
        if flag > 1 || kind >= KINDS || option > NONE {
            return None;
        }
        for (stream, &(_, at)) in self.qwords.iter_mut().zip(&QWORDS) {
            stream.append(&v[at..at + 8]);
        }
        self.clock.time(&v[CLOCK..CLOCK + 12]);
        self.flag.append(&[flag]);
        // 0x3bcca10: jump table 0x7b1ea8, arm i writes LE64 i.
        self.kind.word(u64::from(kind));
        // 0x4513b70: Some passes the byte to 0x41f9590 (LE64 1 for a
        // stored 1, else 0) in child 0; both arms write the tag in child 1.
        if option != NONE {
            self.payload.word(u64::from(option == 1));
        }
        self.tags.word(u64::from(option != NONE));
        Some(())
    }

    fn finish(self) -> ReductionNode {
        let mut qwords = self.qwords.into_iter().map(Stream::finish);
        let mut next = || qwords.next().unwrap();
        group([
            next(),
            next(),
            next(),
            next(),
            self.clock.finish(),
            next(),
            self.flag.finish(),
            next(),
            // Constructor 0x3d1dbd0 makes a one-child node.
            Some(group([self.kind.finish()])),
            // Constructor 0x4512870 makes two children; the payload's
            // constructor 0x41f91c0 makes one.
            Some(group([
                self.payload.finish().map(|bits| group([Some(bits)])),
                self.tags.finish(),
            ])),
        ])
    }
}

/// The `ust` child: [0] Address stream and [1] the ten value columns
/// (both absent without rows), [2] the word at +0x30. Local admission: a
/// nonempty table needs its row buffer and distinct keys.
pub(super) fn subtree(field: &[u8], allocations: &BTreeMap<u64, &[u8]>) -> Option<ReductionNode> {
    let len = usize::try_from(word(field, LEN)).ok()?;
    let mut keys = Stream::new();
    let mut values = None;
    if len != 0 {
        let id = word(field, ROWS);
        if id == 0 {
            return None;
        }
        let rows = allocations.get(&id)?.get(..len.checked_mul(ROW)?)?;
        let mut seen = BTreeSet::new();
        let mut columns = Values::new();
        for row in rows.chunks_exact(ROW) {
            let key = &row[KEY..KEY + 20];
            if !seen.insert(key) {
                return None;
            }
            keys.append(key);
            columns.value(&row[VALUE..VALUE + 0x40])?;
        }
        values = Some(columns.finish());
    }
    Some(group([
        keys.finish(),
        values,
        Some(ReductionNode::Leaf(blake3_hash(&field[COUNT..COUNT + 8]))),
    ]))
}
