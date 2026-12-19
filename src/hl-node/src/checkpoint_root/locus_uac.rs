//! Locus child 11 `uac` at Locus +0x9b0: descriptor 0x64794e8 (72 bytes),
//! visitor 0x46a5870, packet RE-009-i11359-compact-locus-uac. The visitor
//! walks the dense rows (pointer +0x8, length +0x10, stride 0xe8) in index
//! order, passing each row's Address at +0xd0 to the key descriptor
//! 0x648f6f8 and the 200-byte record at +0 to 0x6493520 (0x3b83280). The
//! count child hashes the separate word at +0x30, not the dense length.
//! Runner 0x41adc70 is the one the ring maps use: every row writes into the
//! same three destinations, so each of the 23 record leaves is one stream.
use super::{Stream, group};
use node115_abci::abci_hash::{ReductionNode, blake3_hash};
use std::collections::{BTreeMap, BTreeSet};

/// Offset of `uac` from the Locus base (captures.tsv row 0.11).
pub(super) const UAC: usize = 0x9b0;
/// Descriptor 0x64794e8 size.
pub(super) const UAC_LEN: usize = 0x48;
/// Table words read by 0x46a5870.
const ROWS: usize = 0x8;
const LEN: usize = 0x10;
const COUNT: usize = 0x30;
/// Dense row: record at +0, Address key at +0xd0.
const ROW: usize = 0xe8;
const KEY: usize = 0xd0;
/// 0x3b83280 children 0-3: qwords (descriptor 0x6473ff8, 0x14199b0).
const WORDS: [usize; 4] = [0x30, 0x38, 0x40, 0x48];
/// Children 4-6: 0x3b83490 groups of five qwords at +0, +8, ..., +0x20.
const GROUPS: [usize; 3] = [0x50, 0x78, 0xa0];
const GROUP_WORDS: usize = 5;
/// Children 7-8: 0x4306a30 pairs of a qword (0x6482968) and a clock at +8
/// (0x6482708, 0x3d5e950).
const STAMPS: [usize; 2] = [0, 0x18];
const STAMP_CLOCK: usize = 8;

fn word(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

/// The 23 leaf destinations of 0x3b83280, shared by every row.
struct Activity {
    words: [Stream; 4],
    groups: [[Stream; GROUP_WORDS]; 3],
    stamps: [(Stream, Stream); 2],
}

impl Activity {
    fn new() -> Self {
        Self {
            words: std::array::from_fn(|_| Stream::new()),
            groups: std::array::from_fn(|_| std::array::from_fn(|_| Stream::new())),
            stamps: std::array::from_fn(|_| (Stream::new(), Stream::new())),
        }
    }

    fn record(&mut self, r: &[u8]) {
        for (stream, &at) in self.words.iter_mut().zip(&WORDS) {
            stream.append(&r[at..at + 8]);
        }
        for (streams, &base) in self.groups.iter_mut().zip(&GROUPS) {
            for (i, stream) in streams.iter_mut().enumerate() {
                stream.append(&r[base + 8 * i..base + 8 * i + 8]);
            }
        }
        for ((n, t), &base) in self.stamps.iter_mut().zip(&STAMPS) {
            n.append(&r[base..base + 8]);
            t.time(&r[base + STAMP_CLOCK..base + STAMP_CLOCK + 12]);
        }
    }

    fn finish(self) -> ReductionNode {
        let words = self.words.into_iter().map(Stream::finish);
        let groups = self
            .groups
            .into_iter()
            .map(|g| Some(group(g.into_iter().map(Stream::finish))));
        let stamps = self
            .stamps
            .into_iter()
            .map(|(n, t)| Some(group([n.finish(), t.finish()])));
        group(words.chain(groups).chain(stamps))
    }
}

/// The `uac` child: [0] Address stream and [1] the nine record columns
/// (both absent without rows), [2] the word at +0x30. Local admission, not
/// a claim about the native visitor: a nonempty table needs its row buffer
/// and distinct keys.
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
        let mut activity = Activity::new();
        for row in rows.chunks_exact(ROW) {
            let key = &row[KEY..KEY + 20];
            if !seen.insert(key) {
                return None;
            }
            keys.append(key);
            activity.record(row);
        }
        values = Some(activity.finish());
    }
    Some(group([
        keys.finish(),
        values,
        Some(ReductionNode::Leaf(blake3_hash(&field[COUNT..COUNT + 8]))),
    ]))
}
