// RE-010 #3924. Class-gate projection adapted from RE-010-node115-class-gate-52562e0.
// The two layouts differ only in the gap before Users. Other operations are boundaries.
#![forbid(unsafe_code)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct User(pub [u8; 20]);
impl std::hash::Hash for User {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write(&self.0)
    }
}
use ext::*;
use std::hint::black_box;
#[repr(u8)]
pub enum Success {
    A0([u128; 7]) = 0,
    A1 = 1,
    A2 = 2,
    A3 = 3,
    A4 = 4,
    A5 = 5,
    A6 = 6,
    A7 = 7,
    A8 = 8,
    A9 = 9,
    A10 = 10,
    A11 = 11,
    A12 = 12,
    A13 = 13,
    Unit = 14,
}
pub type ActionResultWrap = Result<Success, ActionError>;
pub type Users = indexmap::IndexMap<User, Info>;
#[repr(C)]
pub struct Exchange<const GAP: usize> {
    pad0: [u8; 0x7b8],
    allow4: bool,
    allow_hi: bool,
    pad1: [u8; GAP],
    users: Users,
    rest: [u8; 0x100],
}
impl<const GAP: usize> Exchange<GAP> {
    fn user_info(&self, u: &User) -> Option<&Info> {
        self.users.get(u)
    }
}
pub struct Args(pub [u64; 6]);
pub struct Built(pub [u64; 20]);
impl Built {
    #[inline(never)]
    fn from_args(a: &Args) -> Built {
        let a = black_box(a);
        black_box(Built([a.0[0]; 20]))
    }
}
#[inline(never)]
fn finish<const GAP: usize>(ex: &mut Exchange<GAP>, user: User, b: Built) -> ActionResultWrap {
    black_box((ex, user, b));
    black_box(Ok(Success::Unit))
}
#[inline(never)]
pub fn class_gate_handler<const GAP: usize>(
    a: &Args,
    user: User,
    ex: &mut Exchange<GAP>,
) -> ActionResultWrap {
    perform_class_gate(a, user, ex)
}
#[inline(always)]
fn perform_class_gate<const GAP: usize>(
    a: &Args,
    user: User,
    ex: &mut Exchange<GAP>,
) -> ActionResultWrap {
    let info = ex.user_info(&{ user }).unwrap_or(&*DEFAULT);
    let ok = if info.class == Class::C4 {
        ex.allow4
    } else {
        ex.allow_hi || info.class < Class::C3
    };
    if !ok {
        return Err(ActionError::Class);
    }
    finish(ex, user, Built::from_args(a))
}
// Keep other users of hash and find visible to the optimizer, as in
// RE-002-node115-indexmap-key-link/probe.rs. Never called by the gate.
#[inline(never)]
fn exercise<V: Default>(map: &mut indexmap::IndexMap<User, V>, k: &User) {
    black_box(map.get(black_box(k)));
    black_box(map.get_index_of(black_box(k)));
    black_box(map.get_full(black_box(k)));
    black_box(map.insert(*k, V::default()));
    black_box(map.get_mut(k));
    black_box(map.entry(*k).or_default());
    black_box(map.contains_key(k));
    black_box(map.swap_remove(k));
    black_box(map.shift_remove(k));
}

use std::hash::{Hash, Hasher};
#[derive(Clone, Copy, PartialEq, Eq)]
struct Key<const N: usize>([u8; N]);
impl<const N: usize> Hash for Key<N> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0);
    }
}
#[inline(never)]
fn touch<const N: usize>(map: &mut indexmap::IndexMap<Key<N>, u64>, k: &Key<N>) {
    black_box(map.get(k));
    black_box(map.insert(*k, 0));
    black_box(map.entry(*k).or_default());
    black_box(map.shift_remove(k));
}

fn main() {
    // Taking the method address keeps the writer available for arbitrary slice lengths.
    #[cfg(not(fixed_inputs))]
    black_box(std::hash::DefaultHasher::write as *const ());
    black_box(touch::<16> as *const ());
    black_box(exercise::<Info> as *const ());
    black_box(class_gate_handler::<{ 0x14d8 - 0x7ba }> as *const ());
    black_box(class_gate_handler::<{ 0x968 - 0x7ba }> as *const ());
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_row() {
        assert_eq!(DEFAULT.time.day.get(), 0xf6401a);
        assert_eq!((DEFAULT.time.sec, DEFAULT.time.ns), (0, 0));
        assert_eq!(DEFAULT.class as u8, 0);
        assert_eq!(DEFAULT.option, None);
        assert!(!DEFAULT.flag);
    }
    fn exercise<const GAP: usize>(map_offset: usize, populated: bool) {
        assert_eq!(std::mem::offset_of!(Exchange<GAP>, users), map_offset);
        let user = User([1; 20]);
        let mut state = Exchange {
            pad0: [0; 0x7b8],
            allow4: false,
            allow_hi: false,
            pad1: [0; GAP],
            users: Users::new(),
            rest: [0; 0x100],
        };
        if populated {
            for key in [User([2; 20]), User([3; 20])] {
                state.users.insert(
                    key,
                    Info {
                        class: Class::C4,
                        ..Info::default()
                    },
                );
            }
        }
        for class in [
            None,
            Some(Class::C0),
            Some(Class::C1),
            Some(Class::C2),
            Some(Class::C3),
            Some(Class::C4),
        ] {
            if let Some(class) = class {
                state.users.insert(
                    user,
                    Info {
                        class,
                        ..Info::default()
                    },
                );
            }
            for bits in 0..4 {
                state.allow4 = bits & 1 != 0;
                state.allow_hi = bits & 2 != 0;
                let result = class_gate_handler(&Args([0; 6]), user, &mut state);
                // al==4 reads +0x7b8. The other arm accepts +0x7b9 or al<3.
                let expected = match class {
                    Some(Class::C4) => bits & 1 != 0,
                    Some(Class::C3) => bits & 2 != 0,
                    _ => true,
                };
                if expected {
                    assert!(matches!(result, Ok(Success::Unit)))
                } else {
                    assert!(matches!(result, Err(ActionError::Class)))
                }
            }
        }
    }
    #[test]
    fn recording() {
        exercise::<{ 0x14d8 - 0x7ba }>(0x14d8, false);
        exercise::<{ 0x14d8 - 0x7ba }>(0x14d8, true);
    }
    #[test]
    fn timed() {
        exercise::<{ 0x968 - 0x7ba }>(0x968, false);
        exercise::<{ 0x968 - 0x7ba }>(0x968, true);
    }
}
