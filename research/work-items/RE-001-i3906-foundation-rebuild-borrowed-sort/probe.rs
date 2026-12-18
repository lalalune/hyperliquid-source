// MIT. Layout witness for sorting borrowed 20-byte keys and borrowed values.
#![forbid(unsafe_code)]
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Key(pub [u8;20]);
pub fn sort_pairs(rows: &mut [(&Key, &u64)]) {
    rows.sort_by(|a,b| a.0.cmp(b.0));
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn boundaries_and_stability() {
        // Oracle: count lexicographically earlier keys, then preserve original order for ties.
        for n in 0..=96 {
            let keys: Vec<Key> = (0..n).map(|i| {
                let mut k=[0u8;20]; k[0]=[0,255,128,127][(i*7)%4];
                k[19]=((i*19)%11) as u8;Key(k)
            }).collect();
            let ids: Vec<u64>=(0..n as u64).collect();
            let mut rows:Vec<_>=keys.iter().zip(ids.iter()).collect();
            sort_pairs(&mut rows);
            for i in 0..n {
                let rank=(0..n).filter(|&j| keys[j].0<keys[i].0 || (keys[j].0==keys[i].0 && j<i)).count();
                assert_eq!(*rows[rank].1,i as u64);
                assert!(std::ptr::eq(rows[rank].0,&keys[i]));
            }
        }
    }
    #[test]
    fn every_key_byte_orders_and_equal_keys_stay_stable() {
        for byte in 0..20 {
            let mut a=Key([0;20]);a.0[byte]=255;
            let b=Key([0;20]);let ids=[0,1,2,3];
            let mut rows=[(&a,&ids[0]),(&b,&ids[1]),(&a,&ids[2]),(&b,&ids[3])];
            sort_pairs(&mut rows);
            assert_eq!(rows.map(|r|*r.1),[1,3,0,2]);
        }
    }
}
