// Offline driver. The ordered-map model and physical crate are built separately.
use model::{Journal, Transient as Ordered, restore};
use physical::{Address, Lanes, Transient, existing_slots, rollback_transient_record};

fn lanes(bytes: &[u8; 32]) -> Lanes {
    let mut out = [0; 4];
    for (i, byte) in bytes.iter().enumerate() {
        out[i / 8] |= u64::from(*byte) << (8 * (i % 8));
    }
    Lanes(out)
}

fn main() {
    let mut ordered = Ordered::new();
    let mut table = Transient::default();
    let mut record = [0; 88];
    record[0] = 10;
    let mut steps = 0;
    for i in 0..4096usize {
        let address = (i % 64) as u8;
        record[1..21].fill(address);
        record[21..24].fill((i / 1024) as u8);
        record[24..56].fill(((i / 64) % 16) as u8);
        record[56..].fill(0);
        if i < 2048 {
            let bit = (i + i / 1024) % 256;
            record[56 + bit / 8] = 1 << (bit % 8);
        }
        let journal = Journal::decode(&record).unwrap();
        restore(Some(&mut ordered), &journal);
        assert!(rollback_transient_record(Some(&mut table), &record));
        let expected = &ordered[&journal.address];
        let actual = existing_slots(&mut table, &Address(journal.address)).unwrap();
        assert_eq!(actual.len(), expected.len());
        for (k, v) in expected {
            assert_eq!(actual.get(&lanes(k)), Some(&lanes(v)));
        }
        steps += 1;
    }
    for a in 0..64 {
        assert!(
            existing_slots(&mut table, &Address([a; 20]))
                .unwrap()
                .is_empty()
        );
    }
    println!(
        "{steps} transitions, 64 retained addresses, 16 slots each, 256 old bits, replace/erase/repeat"
    );
}
