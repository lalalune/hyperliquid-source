use asset::{Assets, Stop};
use selection::Selected;
use std::collections::BTreeMap;
fn main() {
    for n in [0usize, 1, 3, 4, 5, usize::MAX] {
        for dec in 0..=255u8 {
            let mut rows = [[0xa5; 32]; 3];
            for (i, r) in rows.iter_mut().enumerate() {
                r[8..16].copy_from_slice(&(91 + i as u64).to_le_bytes());
                r[16..24].copy_from_slice(&n.to_le_bytes());
                r[29] = dec.wrapping_add(i as u8);
            }
            let mut regions = BTreeMap::from([(91, vec![0, 255, 1, 2]), (93, vec![3, 0, 4, 5])]);
            for group in [9, 10, 9 + (1 << 32)] {
                for index in [0, 1, 2, 3, usize::MAX] {
                    let p = Selected {
                        group,
                        index,
                        mark: 1,
                        size: 1.try_into().unwrap(),
                        tag: 0,
                        scan_word: None,
                    };
                    let a = Assets {
                        group: 9,
                        rows: &rows,
                        regions: &regions,
                    };
                    let early = match a.entry_decimals(&p) {
                        Ok(x) => x as i32,
                        Err(Stop::EntryAsset) => -1,
                        Err(Stop::EntryDecimals) => -2,
                        _ => panic!(),
                    };
                    print!("{early} ");
                    match a.finish(&p) {
                        Ok(x) => {
                            for src in regions.values_mut() {
                                assert_ne!(src.as_ptr(), x.name.as_ptr());
                                src[0] ^= 1;
                            }
                            println!("{} {:?}", x.decimals, x.name);
                            for src in regions.values_mut() {
                                src[0] ^= 1;
                            }
                        }
                        Err(Stop::FinalAsset) => println!("bounds"),
                        Err(Stop::InvalidRegion) => println!("memory"),
                        _ => panic!(),
                    }
                }
            }
        }
    }
}
