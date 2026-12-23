mod reference {
    #![allow(dead_code)]
    include!("../leaf-occupancy/differential.rs");

    pub fn run() {
        let (mut writes, mut trims, mut collapse, mut replaced) = (0, 0, 0, 0);
        for n in [32, 49, 50, 51, 81, 82, 88, 144, 167, 300, 400] {
            for order in 0..3 {
                let mut map = Map::new();
                for i in 0..n {
                    let k = match order {
                        0 => i,
                        1 => n - 1 - i,
                        _ => i * 37 % n,
                    };
                    map.insert(Key(4 * k + 4), [k as u8; 32]);
                }
                for first in (2..=4 * n + 2).step_by(2) {
                    let mut native = map.clone();
                    let mut model = descriptor(&native);
                    let mut shape = leaves(&native);
                    for key in std::iter::once(first).chain((1..=24).map(|i| 4 * (n + i))) {
                        let value = [key as u8; 32];
                        let old = native.insert(Key(key), value);
                        let mut cutoff = None;
                        if native.len() > 50 {
                            let k = *native.keys().nth(native.len() - 50).unwrap();
                            collapse += usize::from(depth(&native) == 2);
                            native = native.split_off(&k);
                            cutoff = Some(k.0);
                            trims += 1;
                        }
                        assert_eq!(model.publish_tree_row(key, value, &mut shape), Some((old, cutoff)));
                        assert_eq!(model, descriptor(&native));
                        assert_eq!(shape, leaves(&native));
                        writes += 1;
                        replaced += usize::from(old.is_some());
                    }
                }
            }
        }
        println!("writes={writes} trims={trims} replaced={replaced} collapse={collapse}");
        assert!(trims > collapse && collapse > 0);
    }
}
fn main() {
    reference::run()
}
