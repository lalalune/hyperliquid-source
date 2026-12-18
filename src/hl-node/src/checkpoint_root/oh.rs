//! Slot 52. The row visitor 0x4e1a9b0 sends its outer clock and
//! vector to separate children. Each 96-byte element groups three
//! 32-byte entries with a count of three (0x3d3eaf0).
use super::{Stream, group, signature_trackers::Reader, with_unit, word_leaf};
use node115_abci::abci_hash::ReductionRow;
use std::collections::BTreeMap;

pub(super) fn rows(image: &[u8], inputs: &BTreeMap<u64, &[u8]>) -> Option<ReductionRow> {
    let mut reader = Reader::new(inputs);
    let history = reader.records(&image[0x3d78..0x3d98], 40)?;
    let count = history.len() as u64;
    let mut clocks = Stream::new();
    let mut lengths = Stream::new();
    let mut triples = Stream::new();
    let mut inner_clocks = Stream::new();
    let mut first = Stream::new();
    let mut second = Stream::new();
    for row in history {
        clocks.time(row);
        lengths.append(&row[32..40]);
        for record in reader.vector(&row[16..], 96)?.chunks_exact(96) {
            triples.word(3);
            for entry in record.chunks_exact(32) {
                inner_clocks.time(&entry[16..]);
                first.append(&entry[..8]);
                second.append(&entry[8..16]);
            }
        }
    }
    let element = triples.finish().map(|sizes| {
        let values = group([
            inner_clocks.finish(),
            with_unit(first.finish()),
            with_unit(second.finish()),
        ]);
        group([Some(values), Some(sizes)])
    });
    let rows = clocks
        .finish()
        .map(|times| group([Some(times), Some(group([element, lengths.finish()]))]));
    Some(ReductionRow {
        index: 52,
        value: group([rows, Some(word_leaf(count))]),
    })
}
