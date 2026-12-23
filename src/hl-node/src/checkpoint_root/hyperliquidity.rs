//! Slot 22. Range maps dispatch 40-byte ring rows through 0x3c6c140.
//! All present payloads append to the same streams, including across
//! separate inner vectors. The order guard is a sibling of this map.
use super::{
    Stream, bucket_guards, group,
    signature_trackers::{Collection, Reader},
    with_unit, word_leaf,
};
use node115_abci::abci_hash::ReductionRow;
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn rows(image: &[u8], inputs: &BTreeMap<u64, &[u8]>) -> Option<ReductionRow> {
    let mut reader = Reader::new(inputs);
    let field = &image[0x3fc8..0x3ff8];
    let records = Collection::LiquidityRanges.rows(&mut reader, field)?;
    let count = records.len() as u64;
    let mut seen = BTreeSet::new();
    let mut keys = Stream::new();
    let mut outer = Stream::new();
    let mut amounts = Stream::new();
    let mut lengths = Stream::new();
    let mut inner = Stream::new();
    let mut selected = Stream::new();
    let mut raw = Stream::new();
    for (key, b) in records {
        if !seen.insert(key) {
            return None;
        }
        keys.append(key);
        // 0x45137f9 subtracts the first qword from zero and tests
        // signed overflow. Only i64::MIN takes the absent arm.
        let present = b[..8] != i64::MIN.to_le_bytes();
        outer.word(u64::from(present));
        if !present {
            continue;
        }
        amounts.append(&b[24..32]);
        lengths.append(&b[16..24]);
        for item in reader.vector(b, 24)?.chunks_exact(24) {
            let tag = u32::from_le_bytes(item[..4].try_into().unwrap());
            if tag > 1 {
                return None;
            }
            inner.word(u64::from(tag));
            if tag == 1 {
                selected.append(&item[8..16]);
            }
            raw.append(&item[16..24]);
        }
    }
    let element = inner.finish().map(|tags| {
        group([
            Some(group([selected.finish(), Some(tags)])),
            with_unit(raw.finish()),
        ])
    });
    let payload = lengths.finish().map(|counts| {
        group([
            with_unit(amounts.finish()),
            Some(group([element, Some(counts)])),
        ])
    });
    let values = outer.finish().map(|tags| group([payload, Some(tags)]));
    let map = group([keys.finish(), values, Some(word_leaf(count))]);
    Some(ReductionRow {
        index: 22,
        value: group([Some(map), Some(bucket_guards::guard(&field[32..48]))]),
    })
}
