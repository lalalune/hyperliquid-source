// MIT. #115 admission check. Config, clock, state and error are projections.
#[cfg(central)]
type Detail = std::mem::MaybeUninit<u64>;
#[cfg(not(central))]
type Detail = u64;
#[cfg(central)]
fn detail(_: u64) -> Detail {
    Detail::uninit()
}
#[cfg(not(central))]
fn detail(n: u64) -> Detail {
    n
}

type Key = [u8; 20];
#[repr(u16)]
pub enum Error {
    Other = 0,
    High(Detail, u64) = 0x18e,
    Failed(Detail, u64) = 0x18f,
    Missing = 0x190,
    Large([u128; 6]) = 417,
}
#[repr(C)]
pub struct State {
    pad: [u64; 12],
    clock: Clock,
    pad2: [u8; 20],
    store: u64,
}
#[derive(Copy, Clone)]
#[repr(C)]
pub struct Clock(u32, u32, u32);
#[repr(C)]
pub struct Config {
    mode: u8,
    amount: u64,
    pad: [u64; 4],
    kind: u64,
}
#[repr(C)]
pub struct Input<'a> {
    limit: Option<u64>,
    config: Option<&'a Config>,
    address: Key,
    special: bool,
    skip: bool,
}
#[cfg(not(test))]
extern "Rust" {
    fn price(c: &Config, t: Clock) -> Result<u64, Error>;
    fn check(state: &u64, key: Key, kind: u64, amount: u64) -> bool;
}
mod keys {
    pub fn is_zero(key: super::Key, other: super::Key) -> bool {
        key == other
    }
}
use keys::is_zero;
fn take(
    state: &State,
    address: Key,
    amount: u64,
    kind: u64,
    limit: Option<u64>,
) -> Result<(), Error> {
    if limit.is_some_and(|max| amount > max) {
        return Err(Error::High(detail(amount), kind));
    }
    if !unsafe { check(&state.store, address, kind, amount) } {
        return Err(Error::Failed(detail(amount), kind));
    }
    Ok(())
}
#[inline(never)]
pub fn guard(state: &State, input: Input) -> Result<Option<(u64, u64, bool)>, Error> {
    if is_zero(input.address, [0; 20]) {
        return Ok(None);
    }
    let cfg = input.config.ok_or(Error::Missing)?;
    if input.skip {
        return Ok(None);
    }
    let limit = if input.special { None } else { input.limit };
    let amount = if input.special {
        if cfg.mode != 0 {
            Ok(cfg.amount)
        } else {
            unsafe { price(cfg, state.clock) }
        }?
    } else {
        unsafe { price(cfg, state.clock) }?
    };
    let kind = cfg.kind;
    take(state, input.address, amount, kind, limit)?;
    Ok(Some((amount, kind, input.special)))
}

#[no_mangle]
pub fn caller(s: &State, i: Input) -> Result<Option<(u64, u64, bool)>, Error> {
    guard(s, i)
}
#[cfg(not(test))]
fn main() {
    std::hint::black_box(caller as *const ());
}

#[cfg(test)]
use tests::{check, price};
#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    #[derive(Default)]
    struct Calls {
        price: usize,
        check: Vec<(Key, u64, u64)>,
        fail_price: bool,
        deny: bool,
    }
    thread_local! { static LOG:RefCell<Calls>=RefCell::default(); }
    pub(super) unsafe fn price(_: &Config, t: Clock) -> Result<u64, Error> {
        assert_eq!((t.0, t.1, t.2), (1, 2, 3));
        LOG.with_borrow_mut(|log| {
            log.price += 1;
            if log.fail_price {
                Err(Error::Other)
            } else {
                Ok(9)
            }
        })
    }
    pub(super) unsafe fn check(state: &u64, key: Key, kind: u64, amount: u64) -> bool {
        assert_eq!(*state, 55);
        LOG.with_borrow_mut(|log| {
            log.check.push((key, kind, amount));
            !log.deny
        })
    }
    fn state() -> State {
        State {
            pad: [0; 12],
            clock: Clock(1, 2, 3),
            pad2: [0; 20],
            store: 55,
        }
    }
    fn address() -> Key {
        let mut k = [0; 20];
        k[19] = 1;
        k
    }
    fn cfg(mode: u8) -> Config {
        Config {
            mode,
            amount: 11,
            pad: [0; 4],
            kind: 27,
        }
    }
    fn input(config: Option<&Config>) -> Input<'_> {
        Input {
            limit: None,
            config,
            address: address(),
            special: false,
            skip: false,
        }
    }
    #[test]
    fn layout() {
        use std::mem::{offset_of, size_of};
        assert_eq!(offset_of!(State, store), 128);
        assert_eq!(offset_of!(State, clock), 96);
        assert_eq!(offset_of!(Config, kind), 48);
        assert_eq!(offset_of!(Input, config), 16);
        assert_eq!(offset_of!(Input, address), 24);
        assert_eq!(offset_of!(Input, special), 44);
        assert_eq!(offset_of!(Input, skip), 45);
        assert_eq!(size_of::<Result<Option<(u64, u64, bool)>, Error>>(), 112);
    }
    #[test]
    fn precedence() {
        let s = state();
        assert!(matches!(
            guard(
                &s,
                Input {
                    address: [0; 20],
                    ..input(None)
                }
            ),
            Ok(None)
        ));
        for i in 0..20 {
            let mut key = [0; 20];
            key[i] = 1;
            assert!(matches!(
                guard(
                    &s,
                    Input {
                        address: key,
                        skip: true,
                        ..input(None)
                    }
                ),
                Err(Error::Missing)
            ));
        }
        assert!(matches!(
            guard(
                &s,
                Input {
                    skip: true,
                    ..input(Some(&cfg(0)))
                }
            ),
            Ok(None)
        ));
        LOG.with_borrow(|l| assert!(l.price == 0 && l.check.is_empty()));
    }
    #[test]
    fn modes_and_limit() {
        for special in [false, true] {
            for mode in [0, 1, 255] {
                for limit in [None, Some(0), Some(8), Some(9), Some(10), Some(u64::MAX)] {
                    LOG.with_borrow_mut(|l| *l = Calls::default());
                    let result = guard(
                        &state(),
                        Input {
                            special,
                            limit,
                            ..input(Some(&cfg(mode)))
                        },
                    );
                    let direct = special && mode != 0;
                    let n = if direct { 11 } else { 9 };
                    let high = !special && limit.is_some_and(|m| m < 9);
                    if high {
                        assert!(matches!(result, Err(Error::High(_, 27))));
                        #[cfg(not(central))]
                        assert!(matches!(result, Err(Error::High(9, 27))));
                    } else {
                        assert!(matches!(result,Ok(Some(x)) if x==(n,27,special)))
                    }
                    LOG.with_borrow(|l| {
                        assert_eq!(l.price, usize::from(!direct));
                        if high {
                            assert!(l.check.is_empty())
                        } else {
                            assert_eq!(l.check, [(address(), 27, n)])
                        }
                    });
                }
            }
        }
    }
    #[test]
    fn propagation() {
        LOG.with_borrow_mut(|l| {
            l.fail_price = true;
            l.deny = true
        });
        for special in [false, true] {
            assert!(matches!(
                guard(
                    &state(),
                    Input {
                        special,
                        limit: Some(0),
                        ..input(Some(&cfg(0)))
                    }
                ),
                Err(Error::Other)
            ));
        }
        LOG.with_borrow(|l| assert!(l.check.is_empty() && l.price == 2));
        let result = guard(
            &state(),
            Input {
                special: true,
                ..input(Some(&cfg(1)))
            },
        );
        assert!(matches!(result, Err(Error::Failed(_, 27))));
        #[cfg(not(central))]
        assert!(matches!(result, Err(Error::Failed(11, 27))));
        LOG.with_borrow(|l| assert_eq!(l.check, [(address(), 27, 11)]));
    }
}
