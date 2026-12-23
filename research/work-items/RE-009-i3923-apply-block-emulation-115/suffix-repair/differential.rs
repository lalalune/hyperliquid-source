mod reference {
    // Reuse the search probes and descriptors from the single-cut experiment.
    #![allow(dead_code)]
    include!("../leaf-occupancy/differential.rs");

    pub fn run() {
        let (mut first, mut second, mut retained) = (0, 0, 0);
        for n in [144, 200, 300, 400] {
            for order in 0..3 {
                let mut map = Map::new();
                for i in 0..n {
                    let k = match order {
                        0 => i,
                        1 => n - 1 - i,
                        _ => i * 37 % n,
                    };
                    map.insert(Key(2 * k + 2), [k as u8; 32]);
                }
                let initial = descriptor(&map);
                let counts = leaves(&map);
                for cut in 0..=n {
                    let mut model = initial.clone();
                    let mut shape = counts.clone();
                    let mut native = map.clone();
                    for (step, at) in [cut, cut + (n - cut) / 3].into_iter().enumerate() {
                        let key = 2 * at + 2 - (at % 2);
                        let next = native.split_off(&Key(key));
                        let result = model.split_tracking_suffix(key, &mut shape).unwrap();
                        assert_eq!(model, descriptor(&native));
                        assert_eq!(result.kept, descriptor(&next));
                        assert_eq!(
                            result.btree_drain_steps,
                            if native.len() < 32 {
                                0
                            } else {
                                native.len() as u64
                            }
                        );
                        if step == 0 {
                            first += 1;
                        } else {
                            second += 1;
                        }
                        if next.len() < 32 || depth(&next) < 2 {
                            assert!(shape.is_empty());
                            break;
                        }
                        assert_eq!(shape, leaves(&next));
                        retained += 1;
                        native = next;
                        model = result.kept;
                    }
                }
            }
        }
        println!("initial={first} repeated={second} retained_shapes={retained}");
        assert_eq!(first, 3144);
        assert!(second > 0);
    }
}
fn main() {
    reference::run()
}
