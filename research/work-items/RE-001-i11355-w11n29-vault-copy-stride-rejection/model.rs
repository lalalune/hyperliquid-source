// SPDX-License-Identifier: MIT
// Independent machine-word model of the complete 289-byte wrapper's own logic.
// Helpers are explicit callbacks, not reconstructed serializers. No pointers dereferenced.
#![forbid(unsafe_code)]
const SENTINEL: u64 = 1 << 63;
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome { KeyError([u64; 3]), Collected([u64; 9]) }
pub fn field(named: bool, words: [u64; 4], stride: u64, key: &[u8],
             mut write_key: impl FnMut(&[u8]) -> (u64,u64),
             mut collect: impl FnMut([u64;9]) -> Outcome) -> Outcome {
    if named {
        let (a,d) = write_key(key);
        if a != 2 { return Outcome::KeyError([SENTINEL,a,d]); }
    }
    let [capacity, base, head, length] = words;
    let descriptor = if capacity == SENTINEL {
        let present = u64::from(base != 0);
        [present,0,base,head,present,0,base,head,if base == 0 {0} else {length}]
    } else {
        let (begin,end,rest) = if length == 0 { (0,0,0) } else {
            let begin = head.wrapping_sub(if head >= capacity {capacity} else {0});
            let available = capacity.wrapping_sub(begin);
            if length > available { (begin,capacity,length.wrapping_sub(available)) }
            else { (begin,begin.wrapping_add(length),0) }
        };
        let ptr = |n:u64| base.wrapping_add(n.wrapping_mul(stride));
        [2,ptr(begin),ptr(end),base,ptr(rest),0,ptr(end),base,rest]
    };
    collect(descriptor)
}
#[cfg(test)] mod tests {
    use super::*;
    #[test] fn wrapped_deques_and_vault_counterexample() {
        let mut cases=0;
        for stride in [40,72] { for cap in 1..=32 { for head in 0..cap { for len in 0..=cap {
            let Outcome::Collected(d)=field(false,[cap,0x1000,head,len],stride,b"h", |_| panic!("unnamed key"),Outcome::Collected) else {panic!()};
            let actual:Vec<u64>=(d[1]..d[2]).step_by(stride as usize).chain((d[3]..d[4]).step_by(stride as usize)).collect();
            let expected:Vec<u64>=(0..len).map(|i|0x1000+((head+i)%cap)*stride).collect();
            assert_eq!(actual,expected); cases+=1;
        }}}}
        println!("deque boundary cases: {cases}");
        let a=field(false,[3,0x1000,1,2],40,b"h", |_|unreachable!(),Outcome::Collected);
        let b=field(false,[3,0x1000,1,2],72,b"user_states", |_|unreachable!(),Outcome::Collected);
        assert_ne!(a,b);
    }
    #[test] fn key_errors_and_short_circuit() {
        for tag in [0,1,3,255,u64::MAX,SENTINEL] {
            assert_eq!(field(true,[0;4],40,b"h", |key| {assert_eq!(key,b"h");(tag,99)}, |_|panic!("must short circuit")),Outcome::KeyError([SENTINEL,tag,99]));
        }
        assert_eq!(field(true,[0,8,99,0],40,b"h", |_|(2,999),Outcome::Collected),Outcome::Collected([2,8,8,8,8,0,8,8,0]));
    }
    #[test] fn tree_tags_and_machine_boundaries() {
        for root in [0,1,u64::MAX] { for height in [0,5,u64::MAX] { for len in [0,1,u64::MAX] {
            let p=u64::from(root!=0);
            assert_eq!(field(false,[SENTINEL,root,height,len],40,b"h", |_|unreachable!(),Outcome::Collected),Outcome::Collected([p,0,root,height,p,0,root,height,if p==0 {0} else {len}]));
        }}}
        // Corrupt/impossible Rust container layouts are modeled as machine arithmetic only.
        // No claim that invoking the real Rust target on these layouts would be defined.
        assert_eq!(field(false,[0,u64::MAX,0,1],40,b"h", |_|unreachable!(),Outcome::Collected),Outcome::Collected([2,u64::MAX,u64::MAX,u64::MAX,39,0,u64::MAX,u64::MAX,1]));
    }
}
