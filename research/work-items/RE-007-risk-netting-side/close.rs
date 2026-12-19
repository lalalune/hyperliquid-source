// SPDX-License-Identifier: MIT
#[inline(never)]
pub(super) fn transition(
    mut p: Position,
    price: u64,
    mut delta: i64,
    mut cash: i64,
    floor: i64,
    cap: u64,
) -> Option<(Position, i64)> {
    if delta == 0 {
        return Some((p, cash));
    }
    {
        p.fields[2] = 0;
        let old = p.size;
        if change(old, delta).signum() != old.signum() {
            p.fields[1] = 0
        }
        if let Leverage::Isolated {
            ref leverage,
            raw_usd: ref mut acc,
        } = p.leverage
        {
            if old != 0 && (delta > 0) != (old > 0) {
                let supplied = delta.unsigned_abs();
                let total = old.unsigned_abs();
                let part = supplied.min(total);
                let close = if delta < 0 {
                    -i64::try_from(part).unwrap()
                } else {
                    part as i64
                };
                let cost = value(price, close)?;
                let before = *acc;
                let positive = match value(price, old) {
                    Some(mark) => credit(before, mark) >= 0,
                    None => old > 0,
                };
                if positive {
                    // Opposite signs imply one positive i64 magnitude, so the minimum fits.
                    let share = allocate(*acc, part as i64, total);
                    *acc = debit(*acc, share);
                    cash = debit(balance(cash, share), cost);
                    // This independent difference can report even when cash fits.
                    let _ = debit(share, cost);
                } else {
                    *acc = debit(*acc, cost);
                    let left = change(old, close);
                    if supplied > total && left == 0 {
                        cash = balance(cash, *acc);
                        *acc = 0;
                    }
                }
                delta = residual(delta, close);
                p.size = move_size(old, close);
            }
            if delta != 0 && (p.size == 0 || (p.size > 0) == (delta > 0)) {
                let bound = if (delta > 0) == (cap < price) {
                    cap
                } else {
                    price
                };
                let exposure = value(bound, delta)?;
                let quotient = exposure.unsigned_abs() / u64::from(leverage.get());
                let fee = i64::try_from(quotient).unwrap();
                *acc = balance(*acc, fee);
                cash = debit(cash, fee);
                cash = debit(cash, value(price, delta)?);
                p.size = move_size(p.size, delta);
                *acc = debit(*acc, exposure);
                cash = balance(cash, exposure);
            }
            if cash < floor {
                *acc = debit(*acc, debit(floor, cash));
                cash = floor;
            }
            if p.size == 0 {
                cash = balance(cash, *acc);
                *acc = 0;
            }
        } else {
            p.size = move_size(old, delta);
            cash = debit(cash, value(price, delta)?);
        }
    }
    Some((p, cash))
}

#[cfg(zero_probe)]
pub(super) fn check_zero() {
    for size in [i64::MIN, -1, 0, 1, i64::MAX] {
        for balance in [i64::MIN, 0, i64::MAX] {
            for d in [1, u32::MAX] {
                let lev = std::num::NonZeroU32::new(d).unwrap();
                for leverage in [
                    Leverage::Cross(lev),
                    Leverage::Isolated {
                        leverage: lev,
                        raw_usd: i64::MIN,
                    },
                    Leverage::Isolated {
                        leverage: lev,
                        raw_usd: i64::MAX,
                    },
                ] {
                    let row = Position {
                        leverage,
                        size,
                        fields: [11, 22, 33, 44],
                        table: u32::MAX,
                    };
                    let (out, cash) =
                        transition(row, u64::MAX, 0, balance, i64::MAX, u64::MAX).unwrap();
                    assert_eq!(
                        (cash, out.size, out.fields, out.table),
                        (balance, size, row.fields, row.table)
                    );
                    match (leverage, out.leverage) {
                        (Leverage::Cross(a), Leverage::Cross(b)) => assert_eq!(a, b),
                        (
                            Leverage::Isolated {
                                leverage: a,
                                raw_usd: x,
                            },
                            Leverage::Isolated {
                                leverage: b,
                                raw_usd: y,
                            },
                        ) => assert_eq!((a, x), (b, y)),
                        _ => panic!("leverage changed"),
                    }
                }
            }
        }
    }
    let row = Position::empty(Leverage::Cross(std::num::NonZeroU32::MIN));
    assert!(transition(row, u64::MAX, 1, 0, 0, 0).is_none());
    let (out, _) = transition(row, 0, -1, 0, 0, 0).unwrap();
    assert_eq!(out.size, -1);
}
