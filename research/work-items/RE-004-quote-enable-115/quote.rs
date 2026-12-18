#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub mod map;
use map::L1Map;
#[repr(C)]
#[derive(Default)]
struct Token {
    prefix: [usize; 9],
    sz: u8,
    wei: u8,
    pad: [u8; 6],
    spots: Vec<usize>,
    gap: [usize; 22],
    fee: u64,
    tail: [usize; 7],
}
#[repr(C)]
pub struct Meta {
    spots: Vec<[usize; 4]>,
    tokens: Vec<Token>,
    gap: [usize; 83],
    since: L1Map<usize, node115_base::time::Sample>,
    flags: L1Map<usize, bool>,
}
#[repr(u16)]
#[derive(Debug, PartialEq)]
pub enum Failure {
    Zero = 0,
    Static(&'static str) = 238,
    Invalid = 257,
    End = 417,
}
#[unsafe(no_mangle)]
pub fn enable(
    m: &mut Meta,
    k: usize,
    time: node115_base::time::Sample,
    force: bool,
) -> Result<(), Failure> {
    let t = m.tokens.get(k).unwrap();
    if t.wei != 8 || !t.spots.iter().any(|&i| m.spots[i][1] == 0) {
        return Err(Failure::Invalid);
    }
    if t.fee != 0 {
        return Err(Failure::Static(
            "quote token deployer trading fee is not zero",
        ));
    }
    if m.flags.get(&k).is_some_and(|v| !force && *v) {
        return Err(Failure::Static("quote token not allowed"));
    }
    m.flags.set_flag(k, false);
    m.since.entry(k).or_insert(time);
    Ok(())
}
fn main() {
    std::hint::black_box(
        enable as fn(&mut Meta, usize, node115_base::time::Sample, bool) -> Result<(), Failure>,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use node115_base::time::{NaiveDateTime, Sample};
    const FIRST: Sample = Sample(NaiveDateTime::MIN);
    const LAST: Sample = Sample(NaiveDateTime::MAX);

    fn state() -> Meta {
        Meta {
            spots: vec![[0, 1, 0, 0], [1, 0, 0, 0]],
            tokens: vec![Token {
                wei: 8,
                spots: vec![0, 1],
                ..Token::default()
            }],
            gap: [0; 83],
            since: L1Map::new(),
            flags: L1Map::new(),
        }
    }

    #[test]
    fn offsets() {
        use std::mem::{offset_of, size_of};
        assert_eq!(size_of::<Token>(), 344);
        assert_eq!(offset_of!(Token, wei), 73);
        assert_eq!(offset_of!(Token, spots), 80);
        assert_eq!(offset_of!(Token, fee), 280);
        assert_eq!(offset_of!(Meta, since), 0x2c8);
        assert_eq!(offset_of!(Meta, flags), 0x2e8);
        assert_eq!(size_of::<Sample>(), 12);
    }

    #[test]
    fn precedence() {
        let mut m = state();
        m.flags.set_flag(0, true);
        m.tokens[0].fee = 1;
        for wei in [7, 9] {
            m.tokens[0].wei = wei;
            assert_eq!(enable(&mut m, 0, FIRST, true), Err(Failure::Invalid));
        }
        m.tokens[0].wei = 8;
        for links in [vec![], vec![0]] {
            m.tokens[0].spots = links;
            assert_eq!(enable(&mut m, 0, FIRST, false), Err(Failure::Invalid));
        }
        m.tokens[0].spots = vec![0, 1];
        assert_eq!(
            enable(&mut m, 0, FIRST, false),
            Err(Failure::Static(
                "quote token deployer trading fee is not zero"
            ))
        );
        m.tokens[0].fee = 0;
        assert_eq!(
            enable(&mut m, 0, FIRST, false),
            Err(Failure::Static("quote token not allowed"))
        );
        assert!(m.since.is_empty());
        assert_eq!(m.flags.get(&0), Some(&true));
        assert_eq!(enable(&mut m, 0, FIRST, true), Ok(()));
        assert_eq!(m.flags.get(&0), Some(&false));
        assert_eq!(enable(&mut m, 0, LAST, false), Ok(()));
        assert_eq!(m.since.get(&0), Some(&FIRST));
    }

    #[test]
    fn short_circuit_and_insert() {
        let mut m = state();
        m.tokens[0].spots.push(usize::MAX);
        enable(&mut m, 0, FIRST, false).unwrap();
        assert_eq!(m.flags.get(&0), Some(&false));
        assert_eq!(m.since.get(&0), Some(&FIRST));
    }

    #[test]
    fn promote_on_miss_demote_below_32() {
        for n in [31, 32, 63, 64] {
            let mut m = state();
            for k in 1..=n {
                m.flags.set_flag(k, true);
                m.since.entry(k).or_insert(LAST);
            }
            enable(&mut m, 0, FIRST, false).unwrap();
            assert_eq!(m.flags.is_large(), n == 64);
            assert_eq!(m.since.is_large(), n == 64);
            assert_eq!(m.flags.get(&n), Some(&true));
            assert_eq!(m.since.get(&n), Some(&LAST));
            m.flags = L1Map::Large((0..n).map(|i| (i, true)).collect());
            m.since = L1Map::Large((0..n).map(|i| (i, LAST)).collect());
            enable(&mut m, 0, FIRST, true).unwrap();
            assert_eq!(m.flags.is_large(), n >= 32);
            assert_eq!(m.since.is_large(), n >= 32);
            assert_eq!(m.since.get(&0), Some(&LAST));
            assert_eq!(m.flags.get(&0), Some(&false));
        }
    }

    #[test]
    #[should_panic(expected = "index out of bounds")]
    fn malformed_link() {
        let mut m = state();
        m.tokens[0].spots = vec![2];
        let _ = enable(&mut m, 0, FIRST, false);
    }

    #[test]
    #[should_panic(expected = "unwrap")]
    fn missing_token() {
        let _ = enable(&mut state(), 1, FIRST, true);
    }
}
