use node115_spot_scalar_conversions::*;
use std::io::{self, Read, Write};

fn main() {
    let mut input = Vec::new();
    io::stdin().read_to_end(&mut input).unwrap();
    let mut out = io::BufWriter::new(io::stdout().lock());
    let mut heap = Vec::new();
    for (i, row) in input.chunks_exact(144).enumerate() {
        if i % 64 == 0 {
            heap.clear();
        }
        let key = u64::from_le_bytes(row[..8].try_into().unwrap());
        let stamp = row[8..20].try_into().unwrap();
        let mut store = SideTwoStore::Ring([(key, row[40..].try_into().unwrap())].into());
        let event = SideTwoEvent {
            key,
            tag: 200,
            word: 0,
            rows: &[],
            account: row[20..40].try_into().unwrap(),
        };
        let (effect, next) = store
            .schedule_quantities(event, &[], &[], [stamp, stamp, [0; 12]], &mut heap)
            .unwrap();
        assert_eq!(effect, QuantityEffect::Bypassed);
        match next {
            QuantityContinuation::Queued => {
                out.write_all(store.selected(key).unwrap()).unwrap();
            }
            QuantityContinuation::RingRemoval(Ok(removed)) => {
                assert!(removed.cleanup_account && store.selected(key).is_none());
                out.write_all(&removed.value).unwrap();
            }
            other => panic!("{other:?}"),
        }
        out.write_all(&[heap.len() as u8]).unwrap();
        for item in &heap {
            out.write_all(item).unwrap();
        }
    }
}
