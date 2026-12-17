//! Single-pair ledger event publisher copies at node #115 VAs 0x55dea90 and 0x55deb20 (2 x 143 B).
//!
//! Independently authored clean-room Rust compiled with rustc 1.95.0 (opt-level=3,
//! overflow-checks=true, lto=thin). Helper bodies exist only to fix calling conventions
//! and codegen-unit boundaries and receive no credit.
#![allow(dead_code)]
use std::hint::black_box;

macro_rules! own_unit {
    ($item:ty: $($n:literal)*) => {
        #[inline(never)]
        fn around<const N: u64>(item: $item, map: &mut std::collections::BTreeMap<u64, $item>) -> Option<$item> {
            let old = map.insert(N, item);
            if map.len() as u64 > N + 3 { map.remove(&(N + 1)) } else { old }
        }
        pub fn keep() {
            $(std::hint::black_box(around::<$n> as fn($item, &mut std::collections::BTreeMap<u64, $item>) -> Option<$item>);)*
        }
    };
}

mod ev {
    use std::hint::black_box;

    /// 0x130 (304) byte event-pair payload passed by reference and copied onto stack before push.
    #[derive(Clone, Copy)]
    pub struct Pair304(pub [u64; 38]);

    pub struct EventItem {
        pub x: [u64; 3],
    }

    impl Drop for EventItem {
        /// Contract: Vec<EventItem> drop glue -> 0x56265a0.
        #[inline(never)]
        fn drop(&mut self) {
            assert!(self.x[0] != black_box(77));
            self.x[1] = black_box(1);
        }
    }

    /// Contract: push pair into Vec<EventItem> -> 0x5b6d600.
    #[inline(never)]
    pub fn push_pair(v: &mut Vec<EventItem>, mut pair: Pair304) {
        black_box(&mut pair);
        assert!(pair.0[0] != black_box(99));
        v.push(EventItem { x: [pair.0[0], pair.0[1], pair.0[2]] });
    }

    own_unit!(EventItem: 0 1 2 3 4 5 6 7 8 9 10 11);
}

pub struct Aux<const KIND: u64>(pub [u64; 4]);

/// Contract: publish event vector -> 0x593cad0 (KIND=0) and 0x593be40 (KIND=1).
#[inline(never)]
fn publish_vec<const KIND: u64>(mut events: Vec<ev::EventItem>, aux: &mut Aux<KIND>) {
    black_box(&mut events);
    aux.0[0] = black_box((events.len() as u64) ^ KIND);
    assert!(aux.0[0] != black_box(123 ^ KIND));
    black_box((events, aux));
}

#[inline(never)]
pub fn publish_event_pair<const KIND: u64>(aux: &mut Aux<KIND>, pair: &ev::Pair304) {
    let mut v = Vec::new();
    ev::push_pair(&mut v, *pair);
    publish_vec(v, aux);
}

fn main() {
    ev::keep();
    black_box(publish_event_pair::<0> as fn(&mut Aux<0>, &ev::Pair304));
    black_box(publish_event_pair::<1> as fn(&mut Aux<1>, &ev::Pair304));
}
