use node115_fee_active_scaling::*;
use std::io::{self, BufRead};
fn key(id: u64) -> [u8; 20] {
    let mut k = [0; 20];
    k[19] = id as u8;
    k
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut w = line.split_whitespace().map(|v| v.parse::<u64>().unwrap());
        let [n, len, growth, items, id, hash] = std::array::from_fn(|_| w.next().unwrap());
        let mut controls: Vec<_> = w.by_ref().take(n as usize + 16).map(|v| v as u8).collect();
        let mut buckets: Vec<_> = w.by_ref().take(n as usize).map(|v| v as usize).collect();
        let mut rows = Vec::with_capacity(len as usize + 1);
        for i in 1..=len {
            rows.push(VolumeBucketRow {
                hash: w.next().unwrap(),
                user: key(i),
                volume: UserVolume::default(),
            });
        }
        let mut t = VolumeTable {
            controls: &mut controls,
            buckets: &mut buckets,
            growth: growth as usize,
            items: items as usize,
            rows: &mut rows,
        };
        let result = t.resolve(key(id), hash);
        for (tag, index) in t.controls.iter().zip(t.buckets.iter_mut()) {
            if *tag >= 128 {
                *index = 0;
            }
        }
        print!(
            "{result:?} {} {} {:?} {:?}",
            t.growth, t.items, t.controls, t.buckets
        );
        for row in t.rows.iter() {
            assert!(matches!(&row.volume.rows,VolumeIndex::Ring(v) if v.is_empty()));
            assert_eq!(row.volume.totals, [0, 0]);
            print!(" {} {}", row.user[19], row.hash);
        }
        println!();
    }
}
