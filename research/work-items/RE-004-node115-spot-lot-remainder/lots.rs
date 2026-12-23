#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
pub struct Input {
    pad: [u64; 2],
    count: u64,
    unit: u64,
}
#[cfg(not(test))]
extern "Rust" {
    fn lots(wei: u64, token: usize, meta: &SpotMeta) -> u64;
}

#[inline]
fn total(st: &SpotUserState, token: usize) -> u64 {
    st.balances.get(&token).map_or(0, |b| b.total_wei)
}
/// # Safety
/// Requires a Rust ABI lots hook compatible with this metadata view.
#[no_mangle]
pub unsafe fn check(r: &Input, pair: usize, state: &SpotClearinghouse) -> (u64, Option<u64>) {
    let token = state.meta.base_token(pair);
    let st = {
        let user = [255; 20];
        state.user_state(&user)
    };
    let wei = total(st, token);
    let unit = r.unit;
    let amount = lots(wei, token, &state.meta);
    let (n, tail) = if let Some(unit) = std::num::NonZeroU64::new(unit) {
        let q = amount / unit;
        let left = r.count.saturating_sub(q);
        let rem = amount % unit;
        (rem != 0).then_some(rem).map_or((left, None), |v| {
            (if r.count > q { left.wrapping_sub(1) } else { 0 }, Some(v))
        })
    } else {
        (r.count, None)
    };
    (n, tail)
}

#[rustfmt::skip]
#[path = "l1/src/spot_meta.rs"]
mod spot_meta;

#[cfg(test)]
fn lots(wei: u64, token: usize, _: &SpotMeta) -> u64 {
    assert_eq!(token, 7);
    wei
}

#[cfg(test)]
mod tests {
    use super::*;
    fn state() -> SpotClearinghouse {
        SpotClearinghouse {
            head: [0; 2],
            meta: SpotMeta {
                spot_infos: vec![SpotInfo {
                    tokens: [7, 5],
                    rest: [0; 2],
                }],
            },
            mid: [0; 0x370 - 0x28],
            user_states: IndexMap::new(),
        }
    }
    fn run(s: &SpotClearinghouse, count: u64, unit: u64) -> (u64, Option<u64>) {
        // SAFETY: the test hook above uses identity conversion.
        unsafe {
            check(
                &Input {
                    count,
                    unit,
                    pad: [0; 2],
                },
                0,
                s,
            )
        }
    }
    fn balance(n: u64) -> TokenBalance {
        TokenBalance {
            total_wei: n,
            hold_wei: 1,
            entry_ntl: 99,
        }
    }
    #[test]
    fn missing_account_and_token() {
        let mut s = state();
        assert_eq!(run(&s, 3, 4), (3, None));
        let mut user = SpotUserState::default();
        user.balances = Map::Small(VecDeque::from([(5, balance(9))]));
        s.user_states.insert(Address([255; 20]), user);
        assert_eq!(run(&s, 3, 4), (3, None));
    }
    #[test]
    fn exact_and_partial_units() {
        let mut s = state();
        for (total, count, unit, expected) in [
            (7, 5, 0, (5, None)),
            (0, 3, 2, (3, None)),
            (6, 5, 2, (2, None)),
            (7, 5, 2, (1, Some(1))),
            (7, 3, 2, (0, Some(1))),
            (7, 0, 2, (0, Some(1))),
            (u64::MAX, 1, 1, (0, None)),
            (u64::MAX, u64::MAX, 1, (0, None)),
            (u64::MAX, 3, 1 << 32, (0, Some((1 << 32) - 1))),
        ] {
            let rows = [(5, balance(2)), (7, balance(total))];
            for balances in [
                Map::Small(VecDeque::from(rows)),
                Map::Large(BTreeMap::from(rows)),
            ] {
                s.user_states.insert(
                    Address([255; 20]),
                    SpotUserState {
                        balances,
                        ..SpotUserState::default()
                    },
                );
                assert_eq!(run(&s, count, unit), expected);
            }
        }
    }
    #[test]
    #[should_panic(expected = "index out of bounds")]
    fn pair_before_zero_unit() {
        let mut s = state();
        s.meta.spot_infos.clear();
        let _ = run(&s, 1, 0);
    }
}
