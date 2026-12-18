// Independently authored layout witness; MIT. Library implementation: Rust alloc,
// MIT OR Apache-2.0. Nominal target key/value types are not recovered here.
#![forbid(unsafe_code)]
use std::collections::VecDeque;
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key(pub [u8; 4]);

#[inline(never)]
pub fn search40(rows: &VecDeque<(Key, [u64; 4])>, needle: &Key) -> Result<usize, usize> {
    rows.binary_search_by(|r| r.0.cmp(needle))
}
#[inline(never)]
pub fn search16(rows: &VecDeque<(Key, u64)>, needle: &Key) -> Result<usize, usize> {
    rows.binary_search_by(|r| r.0.cmp(needle))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn check<V: Clone + PartialEq + std::fmt::Debug>(value: V, search: fn(&VecDeque<(Key,V)>, &Key)->Result<usize,usize>) {
        let mut checks = 0;
        let mut wrapped = 0;
        for n in 0..=64 {
            for duplicates in [false, true] {
                let keys: Vec<Key> = (0..n).map(|i| {
                    let rank = if duplicates {i/3} else {i};
                    Key(((rank as u64 * u32::MAX as u64)/(n as u64+1)) .to_be_bytes()[4..].try_into().unwrap())
                }).collect();
                let mut needles = vec![0, 1, 0xff, 0x100, 0x7fffffff, 0x80000000, 0xfffffffe, 0xffffffff];
                for k in &keys {
                    let v = u32::from_be_bytes(k.0);
                    needles.extend([v, v.saturating_sub(1), v.saturating_add(1)]);
                }
                needles.sort(); needles.dedup();
                for head in 0..n+3 {
                    let mut rows = VecDeque::with_capacity(n+3);
                    let cap = rows.capacity();
                    rows.resize(cap, (Key([0;4]),value.clone()));
                    for _ in 0..head { let x=rows.pop_front().unwrap(); rows.push_back(x); }
                    rows.truncate(n);
                    for (r,k) in rows.iter_mut().zip(&keys) {r.0=*k;}
                    if !rows.as_slices().1.is_empty() {wrapped+=1;}
                    let before=rows.clone();
                    for word in &needles {
                        let key=Key(word.to_be_bytes());
                        // Independent linear rank oracle, numeric big-endian order.
                        let lower=keys.iter().filter(|k|u32::from_be_bytes(k.0)<*word).count();
                        let equal=keys.iter().filter(|k|u32::from_be_bytes(k.0)==*word).count();
                        match search(&rows,&key) {
                            Ok(i)=>assert!(equal>0 && i>=lower && i<lower+equal),
                            Err(i)=>{assert_eq!(equal,0);assert_eq!(i,lower);}
                        }
                        checks+=1;
                    }
                    assert_eq!(rows,before);
                }
            }
        }
        assert!(wrapped>0);
        println!("rank cases={checks}, wrapped layouts={wrapped}");
    }
    #[test] fn forty_byte_rows() {
        assert_eq!(std::mem::size_of::<(Key,[u64;4])>(),40);
        check([0, u64::MAX, 1<<63, 17],search40);
    }
    #[test] fn sixteen_byte_rows() {
        assert_eq!(std::mem::size_of::<(Key,u64)>(),16);
        check(u64::MAX,search16);
    }
}
