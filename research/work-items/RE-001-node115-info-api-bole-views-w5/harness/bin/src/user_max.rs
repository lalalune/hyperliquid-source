use base::{Address, BolePool};
use std::hint::black_box;

#[repr(C)]
pub struct Exchange {
    pub pad0: [u8; 0x670],
    pub bole: BolePool,
}

#[repr(C)]
pub struct Summary {
    pub raw: [u64; 24],
}

impl Drop for Summary {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(self);
    }
}

#[inline(never)]
pub fn make_summary(ex: &Exchange, user: &Address, a: bool, b: bool, c: bool) -> Summary {
    if black_box(false) {
        panic!();
    }
    black_box((ex, user, a, b, c));
    black_box(Summary { raw: [0; 24] })
}

#[inline(never)]
pub fn eval_token(ex: &Exchange, user: Address, token: usize, summary: &Summary) -> Option<f64> {
    if black_box(false) {
        panic!();
    }
    black_box((ex, user, token, summary));
    black_box(None)
}

#[inline(never)]
pub fn bole_user_max(ex: &Exchange, user: &Address) -> (Option<f64>, Summary) {
    let summary = make_summary(ex, user, true, true, true);
    let max_val = ex
        .bole
        .reserves
        .iter()
        .filter_map(|(&token, _)| eval_token(ex, *user, token, &summary))
        .reduce(f64::max);
    (max_val, summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base::SmallMap;
    use std::collections::BTreeMap;

    #[test]
    fn empty_reserves_returns_none_and_summary() {
        let ex = Exchange {
            pad0: [0; 0x670],
            bole: BolePool {
                pad0: [0; 0x58],
                reserves: SmallMap::Large(BTreeMap::new()),
                reserve_factor: 0,
            },
        };
        let user = Address([0x11; 20]);
        let (max_val, summary) = bole_user_max(&ex, &user);
        assert_eq!(max_val, None);
        assert_eq!(summary.raw, [0; 24]);
    }
}
