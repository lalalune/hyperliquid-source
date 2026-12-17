// MIT. Independently authored layout witnesses; alloc retains MIT OR Apache-2.0.
#![forbid(unsafe_code)]
use std::collections::VecDeque;
#[repr(C)]
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct Row<const N:usize> { pub key:u64, pub payload:[u64;N] }
pub fn upper32(rows:&VecDeque<Row<3>>,key:&u64)->usize { rows.partition_point(|row| row.key<=*key) }
pub fn upper64(rows:&VecDeque<Row<7>>,key:&u64)->usize { rows.partition_point(|row| row.key<=*key) }
#[cfg(test)]
mod tests {
    use super::*;
    fn check<const N:usize>(f:fn(&VecDeque<Row<N>>,&u64)->usize)->usize {
        let mut count=0;
        let mut wrapped=0;
        for capacity in [0,1,2,3,4,7,8,15,16,31,32,63,64] {
            for len in 0..=capacity {
                for head in 0..capacity.max(1) {
                    for mode in 0..4 {
                        let mut rows=VecDeque::with_capacity(capacity);
                        // Move the physical head through every allocation slot safely.
                        for _ in 0..head {
                            rows.push_back(Row{key:u64::MAX,payload:[0;N]});
                        }
                        for i in 0..len {
                            if rows.len()==capacity { rows.pop_front(); }
                            rows.push_back(Row{key:match mode {
                                0=>i as u64*2,
                                1=>(i/3) as u64,
                                2=>u64::MAX-(len-i) as u64+1,
                                _=>1u64<<63 | i as u64,
                            },payload:[i as u64;N]});
                        }
                        while rows.len()>len { rows.pop_front(); }
                        if !rows.as_slices().1.is_empty() { wrapped+=1; }
                        let before=rows.clone();
                        let mut queries=vec![0,1,u64::MAX,(1u64<<63)-1,1u64<<63];
                        for row in &rows { queries.extend([row.key.saturating_sub(1),row.key,row.key.saturating_add(1)]); }
                        queries.sort_unstable(); queries.dedup();
                        for q in queries {
                            let expected=rows.iter().filter(|r|r.key<=q).count();
                            assert_eq!(f(&rows,&q),expected,"capacity={capacity} len={len} head={head} mode={mode} q={q}");
                            count+=1;
                        }
                        assert_eq!(rows,before);
                    }
                }
            }
        }
        assert!(wrapped>100);
        count
    }
    #[test] fn boundaries() {
        assert_eq!(std::mem::size_of::<Row<3>>(),32);
        assert_eq!(std::mem::size_of::<Row<7>>(),64);
        let count=check(upper32)+check(upper64);
        println!("boundary_queries={count}");
    }
}
