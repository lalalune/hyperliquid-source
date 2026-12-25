mod reference {
    #![allow(dead_code)]
    include!("../leaf-occupancy/differential.rs");

    pub fn run() {
        let (mut writes, mut replaced, mut splits, mut growth) = (0, 0, 0, 0);
        for n in [32, 50, 81, 88, 144, 200, 300, 400] {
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
                let initial = descriptor(&map);
                let counts = leaves(&map);
                for key in (2..=4 * n + 2).step_by(2) {
                    let mut model = initial.clone();
                    let mut shape = counts.clone();
                    let mut native = map.clone();
                    let old = native.insert(Key(key), [0xab; 32]);
                    assert_eq!(model.write_tree_row(key, [0xab; 32], &mut shape), Some(old));
                    assert_eq!(model, descriptor(&native));
                    assert_eq!(shape, leaves(&native));
                    writes += 1;
                    replaced += usize::from(old.is_some());
                    splits += usize::from(shape.len() > counts.len());
                    growth += usize::from(depth(&native) > depth(&map));
                }
            }
        }
        println!("writes={writes} replaced={replaced} splits={splits} growth={growth}");
        assert!(growth > 0 && splits > growth);
    }
}
fn main() {
    reference::run()
}
