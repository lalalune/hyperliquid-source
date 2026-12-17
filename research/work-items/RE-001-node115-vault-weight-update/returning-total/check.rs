use std::collections::BTreeMap;
use std::io::{self, BufRead};
use weights::{Value, WeightChange};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let initial = fields.next().unwrap().parse().unwrap();
        let delta = fields.next().unwrap().parse().unwrap();
        let ratio = f64::from_bits(fields.next().unwrap().parse().unwrap());
        let mut map = BTreeMap::from([(
            [0; 20],
            Value {
                ratio,
                tail: [9; 40],
            },
        )]);
        let target = [fields.next().unwrap().parse().unwrap(); 20];
        let mut reports = 0;
        let change = WeightChange::prepare(initial, delta, || reports += 1);
        change.write_back(&mut map, target, [5; 12]);
        assert_eq!(map.len(), 1 + usize::from(target[0]));
        assert_eq!(map[&[0; 20]].tail, [9; 40]);
        if target[0] == 1 {
            assert_eq!(&map[&target].tail[..16], &[0; 16]);
            assert_eq!(&map[&target].tail[16..], &[5; 24]);
        }
        println!(
            "{} {} {}",
            reports,
            map[&[0; 20]].ratio.to_bits(),
            map[&target].ratio.to_bits()
        );
    }
}
