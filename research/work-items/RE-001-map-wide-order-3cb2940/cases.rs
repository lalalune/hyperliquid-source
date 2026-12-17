#[cfg(test)]
mod checks {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn order_and_offsets() {
        assert_eq!([offset_of!(Wide,0),offset_of!(Wide,1),offset_of!(Wide,4),
                    offset_of!(Wide,2),offset_of!(Wide,3)], [0,8,56,16,24]);
        assert_eq!(size_of::<(Wide,[u64;5])>(),104);
        assert_eq!(size_of::<(Wide,([u64;5],SmallMap<[u64;4],(SmallMap<u64,[u64;3]>,[u64;4])>))>(),136);
        let top = u64::MAX;
        let mut tail = [0;32];
        tail[31] = 1;
        let keys = [Wide(0,0,0,[0;32],0), Wide(0,0,0,tail,0),
                    Wide(0,0,1,[0;32],0), Wide(0,0,0,[0;32],1),
                    Wide(0,1,0,[0;32],0), Wide(top,0,0,[0;32],0)];
        assert!(keys.windows(2).all(|p| p[0] < p[1]));
    }

    #[test]
    fn bounds_and_duplicate() {
        for n in [0,1,2,20,21,64,65] {
            let pair = |v| (Wide(v,0,0,[0;32],0),[v;5]);
            let rows = || (0..n).rev().map(pair).collect::<Vec<_>>();
            let values: Vec<_> = match small_map::build(rows()).unwrap() {
                SmallMap::Small(v) => {
                    assert!(n <= 64);
                    v.into_iter().map(|p| p.1[0]).collect()
                }
                SmallMap::Large(v) => {
                    assert!(n > 64);
                    v.into_values().map(|v| v[0]).collect()
                }
            };
            assert_eq!(values, (0..n).collect::<Vec<_>>());
            if n >= 2 {
                let mut bad = rows();
                bad[0].0.0 = 0;
                assert!(small_map::build(bad).is_none());
            }
        }
    }
}
