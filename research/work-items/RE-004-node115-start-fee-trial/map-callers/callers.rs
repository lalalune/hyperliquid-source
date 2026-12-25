/// 112 bytes.
#[repr(u16)]
pub enum Error {
    Other([u128; 6]),
    Mode = 0x91,
    Started = 0xea,
    Last = 0x1a1,
}
#[repr(u8)]
pub enum Resp {
    Wide([u128; 7]) = 0,
    Done = 0xe,
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Clock {
    date: i32,
    seconds: u32,
    nanos: u32,
}

// The final transition remains an external ABI boundary.
unsafe extern "Rust" {
    fn start_trial(
        trials: &mut u64,
        user: &Account,
        clock: Clock,
        action: &u64,
        linked: Option<&Children>,
    ) -> Result<(), Error>;
}

mod child {
    use super::*;
    pub fn lookup(map: &IndexMap<Account, Children>, key: Account) -> Option<&Children> {
        map.get(&key)
    }
}

macro_rules! layout {
    ($name:ident, $delta:expr) => {
        mod $name {
            use super::*;
            #[repr(C)]
            pub struct State {
                prefix: [u8; 0x60],
                clock: Clock,
                before_trials: [u8; 0x7d8 + $delta - 0x6c],
                trials: u64,
                before_mode: [u8; 0xb9a - 0x7e0],
                mode: u8,
                before_maps: [u8; 0x3c58 - 0xb9b],
                subs: IndexMap<Account, Children>,
                map: Reverse,
            }
            const _: () = {
                use std::mem::offset_of;
                assert!(offset_of!(State, mode) == 0xb9a + $delta);
                assert!(offset_of!(State, subs) == 0x3c58 + $delta);
                assert!(offset_of!(State, map) == 0x3ca0 + $delta);
            };
            mod started {
                use super::*;
                pub fn has(s: &State, user: &Account) -> bool {
                    let user = *user;
                    s.map.get_index_of(&user).is_some()
                }
            }

            #[inline(never)]
            pub(super) fn start_fee_trial(
                action: &u64,
                user: &Account,
                s: &mut State,
            ) -> Result<Resp, Error> {
                if s.mode == 3 {
                    return Err(Error::Mode);
                }
                if started::has(s, user) {
                    return Err(Error::Started);
                }
                let linked = child::lookup(&s.subs, *user);
                unsafe { start_trial(&mut s.trials, user, s.clock, action, linked) }?;
                Ok(Resp::Done)
            }
        }
    };
}
layout!(compact, 0);
layout!(wide, 0xb70);
