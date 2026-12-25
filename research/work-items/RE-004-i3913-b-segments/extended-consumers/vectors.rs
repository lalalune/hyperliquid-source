mod consumers;
use node115_fee_segments::{ExtendedMaps, Row};
use node115_fees::volume_fold::{PerpKey, PerpVenue, PerpVolume, SpotVolume};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut input = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let mut spot = SpotVolume::default();
        spot.scaled = input.next().unwrap();
        spot.raw = 999;
        let mut perp = PerpVolume::default();
        perp.scaled = input.next().unwrap();
        perp.raw = 1;
        let venue = PerpVenue::new([(PerpKey([2; 20]), perp)].into());
        let maps = ExtendedMaps::new([([1; 20], spot)].into(), vec![venue]);
        let rows = input.next().map(|_| {
            input
                .map(|k| Row {
                    prefix: [u64::MAX; 3],
                    key: [k.try_into().unwrap(); 20],
                    tail: [0xff; 20],
                })
                .collect()
        });
        let code = consumers::ceiling([1; 20], rows.as_ref(), &maps)
            .err()
            .unwrap_or(0);
        let value = consumers::allowance([1; 20], rows.as_ref(), &maps);
        println!("{code} {value}");
    }
}
