use node115_assets::qtys::RecordingOverflowSink;
use node115_fees::vlm::{RawVlm, ScaledVlm, UserVolumeTotals, VolumeMap, fold_volume_maps};

struct Fixture<const N: usize> {
    header: [u8; 72],
    rows: [[u8; N]; 3],
    storage: [u8; 304],
}

impl<const N: usize> Fixture<N> {
    fn new(bit: usize, hash: u64, value: u64, mode: usize) -> Self {
        let mut f = Self {
            header: [0; 72],
            rows: [[0; N]; 3],
            storage: [255; 304],
        };
        f.header[16] = [0, 1, 1, 2, 2][mode];
        f.header[32] = 31;
        f.header[56 + bit / 8] = 1 << (bit % 8);
        let offset = if N == 152 { 80 } else { 64 };
        for (i, row) in f.rows.iter_mut().enumerate() {
            row[offset..offset + 8].copy_from_slice(&(value + i as u64).to_le_bytes());
            row[offset + 8..offset + 16].copy_from_slice(&u64::MAX.to_le_bytes());
            row[N - 5] = u8::from(i != usize::from(mode >= 3) || mode == 1 || mode == 3);
        }
        let start = hash as usize & 31;
        for (lane, index) in [(0, 0usize), (15, 1)] {
            let slot = (start + lane) & 31;
            f.storage[256 + slot] = (hash >> 57) as u8;
            let at = 248 - 8 * slot;
            f.storage[at..at + 8].copy_from_slice(&index.to_le_bytes());
        }
        f.storage.copy_within(256..272, 288);
        f
    }
    fn map(&self) -> VolumeMap<'_, N> {
        VolumeMap {
            header: &self.header,
            rows: &self.rows,
            index_storage: if self.header[16] < 2 {
                &[]
            } else {
                &self.storage
            },
        }
    }
}

fn run(a: &Fixture<152>, b: &Fixture<152>, c: &Fixture<112>, seed: u64) -> (u64, usize) {
    let mut sink = RecordingOverflowSink::default();
    let fallback = |x| UserVolumeTotals {
        scaled: ScaledVlm(x),
        raw: RawVlm(0),
    };
    let result = fold_volume_maps(
        ScaledVlm(seed),
        &[0; 20],
        &[a.map(), b.map()],
        &c.map(),
        (fallback(3), fallback(7)),
        &mut sink,
    );
    (result.0, sink.events.len())
}

// Three static table-hash vectors for the same zero address.
#[test]
fn table_matrix() {
    for i in 0..125 {
        let (x, y, z) = (i % 5, i / 5 % 5, i / 25);
        let a = Fixture::new(0, 0x901a02585a27fba3, 10, x);
        let b = Fixture::new(63, 0xc541f9a30f0486ea, 100, y);
        let c = Fixture::new(66, 0x1c4ee3690c3d0e3c, 1000, z);
        for seed in [5, u64::MAX - 1112] {
            let (v, n) = run(&a, &b, &c, seed);
            let total = [3, 3, 10, 3, 11][x] + [3, 3, 100, 3, 101][y] + [7, 7, 1000, 7, 1001][z];
            assert_eq!(v, seed.saturating_add(total));
            println!("maps {i} {seed} {v} {n}");
        }
    }
}

#[test]
#[should_panic(expected = "index out of bounds")]
fn candidate_at_length() {
    let mut a = Fixture::new(0, 0x901a02585a27fba3, 10, 4);
    a.storage[248 - 3 * 8] = 2;
    run(&a, &a, &Fixture::new(64, 0, 0, 0), 0);
}

#[test]
fn initialized_matrix() {
    use node115_fees::vlm::fold_user_maps;
    for i in 0..125 {
        let a = Fixture::new(0, 0x901a02585a27fba3, 10, i % 5);
        let b = Fixture::new(63, 0xc541f9a30f0486ea, 100, i / 5 % 5);
        let c = Fixture::new(66, 0x1c4ee3690c3d0e3c, 1000, i / 25);
        let maps = [a.map(), b.map()];
        for count in [0, 1, 2] {
            for seed in [0, u64::MAX - 1112, u64::MAX] {
                let mut sink = RecordingOverflowSink::default();
                let v = fold_user_maps(
                    ScaledVlm(seed),
                    &[0; 20],
                    &maps[..count],
                    &c.map(),
                    &mut sink,
                );
                let n = sink.events.len();
                if i == 0 {
                    assert_eq!((v.0, n), (seed, 0));
                }
                if i == 124 && count == 2 {
                    assert_eq!(v.0, seed.saturating_add(1113));
                    assert_eq!(n, 2 + usize::from(seed != 0));
                }
                println!("lazy {i} {count} {seed} {} {n}", v.0);
            }
        }
    }
}
