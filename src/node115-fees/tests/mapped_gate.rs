use node115_assets::qtys::{OverflowKind, OverflowSink};
use node115_fees::{ScaledVlm, solvency::TagFourTables, vlm::VolumeMap};
use std::cell::RefCell;

struct Events<'a>(&'a RefCell<String>);
impl OverflowSink for Events<'_> {
    fn report(&mut self, kind: OverflowKind) {
        self.0
            .borrow_mut()
            .push(if kind == OverflowKind::SignedAdd {
                's'
            } else {
                'v'
            });
    }
}

fn run(mode: usize, count: u8, bit: usize, floor: u64, base: i64, delta: i64) {
    let mut header = [0; 72];
    header[16] = [0, 1, 1, 2, 2, 2][mode];
    header[32] = 31;
    header[56 + bit / 8] = 1 << (bit % 8);
    let mut rows = [[0; 56]; 2];
    rows[0][51] = u8::from(mode != 2);
    rows[1][32] = u8::from(mode == 3);
    for row in &mut rows {
        row[8..16].copy_from_slice(&0x123456789abcdef0u64.to_le_bytes());
        row[16] = count;
    }
    let hash = if bit == 0 {
        0x901a02585a27fba3u64
    } else {
        0xc541f9a30f0486ea
    };
    let mut data = [255; 304];
    for (distance, id) in [(0, 0usize), (1, if mode == 5 { 2 } else { 1 })] {
        let slot = (hash as usize + distance) & 31;
        data[256 + slot] = (hash >> 57) as u8;
        let at = 248 - slot * 8;
        data[at..at + 8].copy_from_slice(&id.to_le_bytes());
    }
    data.copy_within(256..272, 288);
    let mut one = [0; 72];
    one[16] = 1;
    let mut perp = [0; 152];
    perp[80] = 7;
    perp[88..96].fill(255);
    let mut spot = [0; 112];
    spot[64] = 4;
    spot[72] = 1;
    let tables = TagFourTables {
        batches: VolumeMap {
            header: &header,
            rows: &rows,
            index_storage: if mode < 3 { &[] } else { &data },
        },
        perps: &[VolumeMap {
            header: &one,
            rows: &[perp],
            index_storage: &[],
        }],
        spot: VolumeMap {
            header: &one,
            rows: &[spot],
            index_storage: &[],
        },
    };
    let mut records = [[0; 64]; 3];
    records[1][43] = 1;
    let events = RefCell::new(String::new());
    let outcome = tables.check(
        &[0; 20],
        |pointer| {
            assert_eq!(pointer, 0x123456789abcdef0);
            assert_eq!(events.borrow().as_str(), "v");
            events.borrow_mut().push('r');
            &records
        },
        (base, delta),
        (ScaledVlm(floor), -1),
        &mut Events(&events),
    );
    if mode == 4 && count == 3 && delta == -7 {
        assert_eq!(outcome.is_ok(), floor <= 33);
    }
    let payload = match outcome {
        Ok(()) => "pass".to_owned(),
        Err(e) => format!(
            "{:x} {:016x} {:016x}",
            e.code,
            e.volume_threshold.to_bits(),
            e.signed_threshold.to_bits()
        ),
    };
    println!(
        "mapped {mode} {count} {bit} {floor} {base} {delta} {payload} {}",
        events.into_inner()
    );
}

#[test]
fn mapped() {
    for mode in 0..5 {
        for count in 0..=3 {
            for bit in [0, 63] {
                for floor in [11, 12, 22, 23, 33, 34, u64::MAX] {
                    for (base, delta) in [(5, -7), (5, -6), (i64::MAX, 1)] {
                        run(mode, count, bit, floor, base, delta);
                    }
                }
            }
        }
    }
}

#[test]
#[should_panic(expected = "index out of bounds")]
fn corrupt_bucket() {
    run(5, 1, 0, 11, 5, -7);
}

#[test]
#[should_panic(expected = "range end index")]
fn truncated_storage() {
    run(4, 4, 63, 11, 5, -7);
}
