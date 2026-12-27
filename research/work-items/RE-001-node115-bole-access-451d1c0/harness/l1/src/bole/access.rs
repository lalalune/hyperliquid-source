//! Full BOLE access check (`0x451d1c0..0x451d2fe`, 318 bytes, NO-LSDA).
//! Names are inferred; offsets, return tags, and lazy reserve lookup are observed in node #115.
#![forbid(unsafe_code)]

use base::{Enabled, Error, Kind, Op, State};

#[inline(never)]
pub fn allowed(_skip: &Kind, op: Op, token: u64, state: &State) -> Result<(), Error> {
    let f14a = state.block_borrow;
    let (reduce, borrow, skip_res) = match op {
        Op::Borrow => (false, true, true),
        Op::Supply(_) => (false, false, !state.require_supply_liquidity),
        Op::Repay(_) => (true, true, true),
        Op::Withdraw => (true, false, true),
    };
    if !reduce {
        if state.enabled != Enabled::On {
            Err(Error::E10)
        } else {
            Ok(())
        }?;
        if borrow & state.block_borrow_and_withdraw {
            return Err(Error::E10);
        }
        if borrow & f14a {
            return Err(Error::E5);
        }
        if !skip_res {
            let r = state.reserve(token).ok_or(Error::E6)?;
            if r.liquidity_48 == 0 {
                return Err(Error::E6);
            }
        }
        Ok(())
    } else {
        if state.enabled == Enabled::On {
            if !borrow && state.block_borrow_and_withdraw {
                return Err(Error::E10);
            }
            Ok(())
        } else {
            Err(Error::E10)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base::l1_map::L1Map;
    use base::{Reserve, Units};
    use std::collections::{BTreeMap, VecDeque};

    fn mk_reserve(liq: u64) -> Reserve {
        Reserve {
            pad0: [0; 9],
            liquidity_48: liq,
            pad1: [0; 12],
        }
    }

    fn mk_state(reserves: L1Map<u64, Reserve>, bits: u8) -> State {
        State {
            pad0: [0; 11],
            reserves,
            pad1: [0; 0x14a - 0x78],
            block_borrow: (bits & 1) != 0,
            require_supply_liquidity: (bits & 2) != 0,
            enabled: if (bits & 4) != 0 { Enabled::On } else { Enabled::Off },
            block_borrow_and_withdraw: (bits & 8) != 0,
        }
    }

    #[test]
    fn exhaustive_matrix_small_and_large() {
        let ops = [
            Op::Borrow,
            Op::Supply(Units(100)),
            Op::Repay(Units(100)),
            Op::Withdraw,
        ];
        for large in [false, true] {
            for liq_case in [None, Some(0u64), Some(1u64), Some(99u64)] {
                let reserves = if large {
                    let mut m = BTreeMap::new();
                    if let Some(v) = liq_case {
                        m.insert(42, mk_reserve(v));
                    }
                    L1Map::Large(m)
                } else {
                    let mut d = VecDeque::new();
                    if let Some(v) = liq_case {
                        d.push_back((42, mk_reserve(v)));
                    }
                    L1Map::Small(d)
                };
                for bits in 0u8..16 {
                    let state = mk_state(reserves.clone(), bits);
                    let f_borrow = (bits & 1) != 0;
                    let f_supply_liq = (bits & 2) != 0;
                    let f_enabled = (bits & 4) != 0;
                    let f_bw = (bits & 8) != 0;
                    for op in ops {
                        let got = allowed(&Kind::Plain, op, 42, &state);
                        let want = if !f_enabled {
                            Err(Error::E10)
                        } else if f_bw && matches!(op, Op::Borrow | Op::Withdraw) {
                            Err(Error::E10)
                        } else if matches!(op, Op::Borrow) && f_borrow {
                            Err(Error::E5)
                        } else if matches!(op, Op::Supply(_)) && f_supply_liq {
                            match liq_case {
                                Some(v) if v != 0 => Ok(()),
                                _ => Err(Error::E6),
                            }
                        } else {
                            Ok(())
                        };
                        assert_eq!(got, want, "large={large} liq={liq_case:?} bits={bits:#x} op={op:?}");
                    }
                }
            }
        }
    }
}
