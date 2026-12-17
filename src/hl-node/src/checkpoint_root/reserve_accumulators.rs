//! Slot 36. The 80-byte rows at 0x3c69bc0 contain the key and a
//! 72-byte value. The four-group visitor 0x430a160 and its five-group
//! child 0x3d2afa0 both permute the source order.
use super::{Stream, group, signature_trackers::Reader, with_unit, word_leaf};
use node115_abci::abci_hash::ReductionRow;
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn rows(image: &[u8], inputs: &BTreeMap<u64, &[u8]>) -> Option<ReductionRow> {
    let mut reader = Reader::new(inputs);
    let records = reader.records(&image[0x4038..0x4058], 80)?;
    let count = records.len() as u64;
    let mut seen = BTreeSet::new();
    let mut columns: [Stream; 8] = std::array::from_fn(|_| Stream::new());
    let mut times = Stream::new();
    let mut tags = Stream::new();
    for entry in records {
        if !seen.insert(&entry[..8]) {
            return None;
        }
        // Include the key. All seven other qwords, including the
        // four movsd fields, are copied without numeric conversion.
        for (out, at) in columns.iter_mut().zip([0, 56, 64, 72, 8, 16, 24, 32]) {
            out.append(&entry[at..at + 8]);
        }
        let present = entry[40..44] != [0; 4];
        if present {
            times.time(&entry[40..52]);
        }
        tags.word(u64::from(present));
    }
    let [keys, first, quantity, scalar, a, b, c, last] = columns.map(Stream::finish);
    let values = tags.finish().map(|markers| {
        let optional = group([times.finish(), Some(markers)]);
        let nested = group([a, b, c, Some(optional), last]);
        group([first, with_unit(quantity), scalar, Some(nested)])
    });
    Some(ReductionRow {
        index: 36,
        value: group([keys, values, Some(word_leaf(count))]),
    })
}
