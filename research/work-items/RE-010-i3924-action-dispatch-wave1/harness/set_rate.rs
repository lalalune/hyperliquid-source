#![forbid(unsafe_code)]
#![allow(dead_code)]

use ext_abi::{L1Error, SubState, Time12, User, ValSmall};
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

#[cfg(not(test))]
#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

#[repr(C)]
pub struct Exchange2<A> {
    pub pad0: [u8; 0x60],
    pub time: Time12,
    pub pad_t: u32,
    pub aux: A,
    pub pad1: [u8; 0xd98 - 0x70],
    pub map: L1Map<User, ValSmall>,
    pub pad2: [u8; 0x37f0 - 0xd98 - 32],
    pub sub: SubState,
}

pub struct LiveAux(pub [u64; 0xb70 / 8]);
pub struct SimAux;

pub mod other_cgu {
    use super::*;

    #[inline(never)]
    pub fn find_val_small(d: &VecDeque<(User, ValSmall)>, k: &User) -> Result<usize, usize> {
        if black_box(false) {
            panic!("oob");
        }
        d.binary_search_by(|(x, _)| x.cmp(k))
    }

    #[inline(never)]
    pub fn entry_val_small<'a>(
        m: &'a BTreeMap<User, ValSmall>,
        k: &User,
    ) -> Option<(&'a User, &'a ValSmall)> {
        m.get_key_value(k)
    }

    #[inline(never)]
    pub fn entry_val_small2<'a>(m: &'a BTreeMap<User, ValSmall>, k: &User) -> Option<&'a ValSmall> {
        m.get(k)
    }
}

pub mod handler {
    use super::*;

    #[inline(always)]
    fn validate_str(s: &String) -> Result<&str, L1Error> {
        if s.len() <= 100 {
            Ok(s.as_str())
        } else {
            Err(L1Error::NameTooLong(s as *const String as usize))
        }
    }

    #[inline(never)]
    pub fn drop_err_a(e: L1Error) {
        black_box(&e);
        drop(e);
    }

    #[inline(never)]
    pub fn drop_err_b(e: L1Error) {
        black_box(&e);
        drop(e);
    }

    fn parse_rate(raw: &str) -> Result<f64, L1Error> {
        let dec = ext_abi::parse_decimal(raw)?;
        ext_abi::decimal_to_f64(&dec).ok_or(L1Error::EAf)
    }

    impl L1Map<User, ValSmall> {
        #[inline(always)]
        fn contains_val(&self, k: User) -> bool {
            match self {
                L1Map::Small(rows) => other_cgu::find_val_small(rows, &k).is_ok(),
                L1Map::Large(tree) => tree.contains_key(&k),
            }
        }
    }

    impl<A> Exchange2<A> {
        #[inline(never)]
        pub fn set_rate(&mut self, user: &User, input: String) -> Result<(), L1Error> {
            if !self.map.contains_val(*user) {
                return Err(L1Error::E95);
            }
            let s = input;
            let time = self.time;
            let raw = validate_str(&s)?;
            let rate = parse_rate(raw)?;
            ext_abi::apply_rate(&mut self.sub, &time, user, rate)
        }
    }
}

pub mod sim_cgu {
    use super::*;

    #[inline(never)]
    pub fn invoke_sim(ex: &mut Exchange2<SimAux>, u: &User, s: String) -> Result<(), L1Error> {
        ex.set_rate(u, s)
    }
}

#[cfg(not(test))]
fn main() {
    black_box(other_cgu::entry_val_small as *const ());
    black_box(other_cgu::entry_val_small2 as *const ());
    black_box(handler::drop_err_a as *const ());
    black_box(handler::drop_err_b as *const ());
    black_box(Exchange2::<()>::set_rate as *const ());
    black_box(Exchange2::<LiveAux>::set_rate as *const ());
    black_box(sim_cgu::invoke_sim as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_noop(map: L1Map<User, ValSmall>) -> Exchange2<()> {
        Exchange2 {
            pad0: [0; 0x60],
            time: Time12(1234, 5, 6),
            pad_t: 0,
            aux: (),
            pad1: [0; 0xd98 - 0x70],
            map,
            pad2: [0; 0x37f0 - 0xd98 - 32],
            sub: SubState::default(),
        }
    }

    #[test]
    fn set_rate_small_and_large_paths() {
        let u = User([0x11; 20]);
        let missing = User([0x22; 20]);

        let mut vd = VecDeque::new();
        vd.push_back((u, ValSmall([1, 2])));
        let mut ex = make_noop(L1Map::Small(vd));

        assert!(matches!(ex.set_rate(&missing, "0.5".into()), Err(L1Error::E95)));
        assert!(ex.set_rate(&u, "0.50".into()).is_ok());
        assert_eq!(ex.sub.0[0], 1234);
        assert_eq!(ex.sub.0[1], 0x11);
        assert_eq!(f64::from_bits(ex.sub.0[2]), 1.0);

        let mut bt = BTreeMap::new();
        bt.insert(u, ValSmall([3, 4]));
        let mut ex_large = make_noop(L1Map::Large(bt));
        assert!(ex_large.set_rate(&u, "12345678".into()).is_ok());
        assert_eq!(f64::from_bits(ex_large.sub.0[2]), 2.0);
    }

    #[test]
    fn set_rate_validation_and_parse_errors() {
        let u = User([0x33; 20]);
        let mut bt = BTreeMap::new();
        bt.insert(u, ValSmall([0, 0]));
        let mut ex = make_noop(L1Map::Large(bt));

        // Exactly 100 bytes succeeds; 101 bytes returns NameTooLong (0x158).
        assert!(ex.set_rate(&u, "a".repeat(100)).is_ok());
        assert!(matches!(
            ex.set_rate(&u, "a".repeat(101)),
            Err(L1Error::NameTooLong(_))
        ));
        assert!(matches!(
            ex.set_rate(&u, "bad_dec".into()),
            Err(L1Error::Small(7, 42))
        ));
        assert!(matches!(
            ex.set_rate(&u, "bad_f64".into()),
            Err(L1Error::EAf)
        ));
    }
}
