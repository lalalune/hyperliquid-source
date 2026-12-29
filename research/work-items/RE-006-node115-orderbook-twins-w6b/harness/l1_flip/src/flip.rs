//! Perpetual matching sign-flip user collector (`0x22f6d50`). MIT.
use crate::qtys::{Sz, Szi, User};
use book::{Pair, Side};
use std::collections::BTreeSet;

#[repr(C)]
pub struct WalkSide {
    pub diff: Option<Szi>,
    _mid: [u8; 0xe8],
    pub user: User,
    _tail: [u8; 0x14],
}
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(offset_of!(WalkSide, diff) == 0);
    assert!(offset_of!(WalkSide, user) == 0xf8);
    assert!(size_of::<WalkSide>() == 0x120);
};

#[repr(C)]
pub struct Trade {
    _head: [u8; 0x250],
    pub sz: Sz,
}
const _: () = {
    assert!(std::mem::offset_of!(Trade, sz) == 0x250);
};

#[inline(never)]
pub fn call_emap(
    sides: &Pair<WalkSide>,
    trade: &Trade,
    flipped_users: &mut BTreeSet<User>,
) -> Pair<User> {
    sides.emap_ref(|side, ws| {
        if let Some(prev_sz) = ws.diff {
            let delta = match side {
                Side::Bid => trade.sz.to_signed(),
                Side::Ask => trade.sz.to_signed().neg(),
            };
            let next_sz = prev_sz.sat_add(delta);
            if prev_sz.flipped_sign(next_sz) {
                flipped_users.insert(ws.user);
            }
        }
        ws.user
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_side(diff: Option<i64>, id: u8) -> WalkSide {
        WalkSide {
            diff: diff.map(Szi),
            _mid: [0; 0xe8],
            user: User([id; 20]),
            _tail: [0; 0x14],
        }
    }

    #[test]
    fn collects_bid_and_ask_sign_flips() {
        let sides = Pair([mk_side(Some(-5), 1), mk_side(Some(5), 2)]);
        let trade = Trade { _head: [0; 0x250], sz: Sz(10) };
        let mut flipped = BTreeSet::new();
        let out = call_emap(&sides, &trade, &mut flipped);
        assert_eq!(out, Pair([User([1; 20]), User([2; 20])]));
        assert!(flipped.contains(&User([1; 20])));
        assert!(flipped.contains(&User([2; 20])));
    }

    #[test]
    fn zero_or_same_sign_does_not_flip() {
        let sides = Pair([mk_side(Some(0), 3), mk_side(Some(20), 4)]);
        let trade = Trade { _head: [0; 0x250], sz: Sz(5) };
        let mut flipped = BTreeSet::new();
        let _ = call_emap(&sides, &trade, &mut flipped);
        assert!(flipped.is_empty());
    }
}
