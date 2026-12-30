// Clean-room reconstruction of vec::IntoIter<Order>::fold clearinghouse batch collect (0x2703230).
#![allow(dead_code)]
use std::hint::black_box as bb;
pub use dec::Error;
pub use extra::{Address, Extra};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Side {
    A,
    B,
    C,
}

#[derive(Clone, Copy, Debug)]
pub struct Kind {
    pub a: Side,
    pub b: [u8; 8],
    pub c: u8,
    pub d: [u8; 6],
}

#[derive(Clone, Copy, Debug)]
pub struct Order {
    pub head: Option<u64>,
    pub kind: Kind,
    pub x20: u64,
    pub time: u64,
    pub tail: [u64; 3],
}

extern "C-unwind" {
    fn ext_fill_drop(x: u64);
}

pub enum Fee {
    No,
    Yes(u64),
    Part(u32),
}

pub struct Half {
    pub o: Option<u64>,
    pub p: Option<u64>,
    pub fee: Fee,
    pub rest: [u64; 30],
}

pub struct Fill {
    pub a: Half,
    pub b: Half,
    pub w: [u64; 6],
    pub z: u32,
    pub flag: bool,
}

impl Drop for Fill {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe {
            ext_fill_drop(self.w[0]);
        }
    }
}

pub struct BookInner(pub std::ptr::NonNull<u64>, pub [u64; 2]);

impl Drop for BookInner {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe {
            ext_fill_drop(self.1[0]);
        }
    }
}

pub enum Book {
    Map(BookInner),
    Q(std::ptr::NonNull<u64>, [u64; 3]),
}

pub struct Done {
    pub fills: Vec<Fill>,
    pub book: Book,
    pub v: u64,
    pub p: u64,
    pub q: u64,
    pub r: bool,
    pub flag: bool,
}

const _: () = {
    assert!(core::mem::size_of::<Book>() == 32);
    assert!(core::mem::size_of::<Done>() == 88);
    assert!(core::mem::offset_of!(Done, fills) == 0);
    assert!(core::mem::offset_of!(Done, v) == 0x38);
    assert!(core::mem::offset_of!(Done, flag) == 0x51);
};

pub struct Block(pub [u64; 162]);
pub struct Inner {
    pub v: Vec<u64>,
    pub pad: [u64; 245],
}
pub struct State {
    pub inner: Inner,
    pub blocks: Vec<Block>,
}
pub struct R(pub [u64; 6]);
pub struct Small {
    pub head: Option<u64>,
    pub x20: u64,
    pub flag: bool,
}
pub struct Action<'a> {
    pub order: Order,
    pub i: &'a usize,
    pub fills: Vec<Fill>,
    pub extra: Option<Extra>,
    pub opt: &'a Option<u32>,
    pub user: &'a Address,
}

#[inline(never)]
pub(crate) fn handle(s: &State, a: Action<'_>) -> Result<Done, Error> {
    unsafe {
        ext_fill_drop(a.order.time);
    }
    if s.inner.pad[1] == a.order.time {
        return Err(Error::E3);
    }
    Ok(Done {
        fills: a.fills,
        book: Book::Map(BookInner(std::ptr::NonNull::dangling(), [0; 2])),
        v: s.inner.pad[2].wrapping_add(*a.i as u64),
        p: a.order.x20,
        q: a.opt.unwrap_or(7) as u64,
        r: false,
        flag: a.user[0] == 0,
    })
}

#[inline(never)]
pub(crate) fn settle(d: &Done, b: &Block) -> R {
    unsafe {
        ext_fill_drop(d.v ^ d.p ^ b.0[0]);
    }
    R([d.v, d.p, b.0[0], b.0[1], d.q, d.fills.len() as u64])
}

#[inline(never)]
pub(crate) fn fee2(s: &State, v: u32, time: u64, mut user: Address, dv: u64, sm: &Small) -> u64 {
    user[0] ^= 1;
    bb(&mut user);
    unsafe {
        ext_fill_drop(v as u64 ^ time ^ user[0] as u64);
    }
    v as u64 ^ time ^ user[3] as u64 ^ dv ^ sm.x20 ^ s.inner.pad[3]
}

pub mod wrap {
    use super::*;

    #[inline(never)]
    pub fn pad_wrap() {
        let mut s = [0u64; 32];
        for i in 0..32 {
            s[i] = bb(i as u64).wrapping_mul(13).wrapping_add(bb(5));
        }
        for i in 0..32 {
            s[i] = s[i].rotate_left((i & 7) as u32) ^ bb(s[(i + 1) & 31]);
        }
        for i in 0..32 {
            s[i] = s[i].wrapping_add(bb(s[(i + 3) & 31]).wrapping_mul(19));
        }
        bb(s);
    }

    pub(crate) fn apply(
        state: &State,
        user: Address,
        extra: Option<Extra>,
        i: usize,
        opt: Option<u32>,
        order: &Order,
    ) -> Result<Done, Error> {
        handle(
            state,
            Action {
                order: *order,
                i: &i,
                fills: Vec::new(),
                extra,
                opt: &opt,
                user: &user,
            },
        )
    }

    pub(crate) fn get_block(state: &State, time: u64) -> &Block {
        state.blocks.get((time / 10000) as usize).ok_or(Error::E342).unwrap()
    }

    pub(crate) fn do_fee2(
        state: &State,
        v: u32,
        time: u64,
        user: Address,
        dv: u64,
        head: Option<u64>,
        x20: u64,
        flag: bool,
    ) -> u64 {
        fee2(state, v, time, user, dv, &Small { head, x20, flag })
    }
}

pub mod clearinghouses {
    use super::*;

    #[inline(never)]
    pub fn keep_abi() {
        wrap::pad_wrap();
        bb(handle as for<'a> fn(&State, Action<'a>) -> Result<Done, Error>);
        bb(settle as fn(&Done, &Block) -> R);
        bb(fee2 as fn(&State, u32, u64, Address, u64, &Small) -> u64);
        let mut s = [0u64; 128];
        for i in 0..128 {
            s[i] = bb(i as u64).wrapping_mul(31).wrapping_add(bb(7));
        }
        for i in 0..128 {
            s[i] = s[i].rotate_left((i & 7) as u32) ^ bb(s[(i + 1) & 127]);
        }
        for i in 0..128 {
            s[i] = s[i].wrapping_add(bb(s[(i + 3) & 127]).wrapping_mul(17));
        }
        for i in 0..128 {
            s[i] = s[i].rotate_right((i & 15) as u32) ^ bb(s[(i + 5) & 127]);
        }
        for i in 0..128 {
            s[i] = s[i].wrapping_sub(bb(s[(i + 7) & 127]).wrapping_mul(29));
        }
        for i in 0..128 {
            s[i] = s[i].rotate_left((i & 11) as u32) ^ bb(s[(i + 9) & 127]);
        }
        for i in 0..128 {
            s[i] = s[i].wrapping_add(bb(s[(i + 13) & 127]).wrapping_mul(43));
        }
        for i in 0..128 {
            s[i] = s[i].rotate_right((i & 19) as u32) ^ bb(s[(i + 17) & 127]);
        }
        bb(s);
    }

    #[inline(never)]
    pub fn run(
        state: &State,
        orders: Vec<Order>,
        user: &Address,
        extra: &Option<Extra>,
        opt: &Option<u32>,
        total: &mut qtys::Qty,
    ) -> Vec<Result<R, Error>> {
        orders
            .into_iter()
            .enumerate()
            .map(|(i, order)| {
                let flag = order.kind.c == 2 && order.kind.a == Side::A;
                wrap::apply(state, *user, extra.clone(), i, *opt, &order)
                    .map(|done| {
                        for f in &done.fills {
                            let h = if f.flag { &f.b } else { &f.a };
                            let fee = match h.fee {
                                Fee::Yes(v) => v,
                                _ => 0,
                            };
                            total.sat_add_assign(fee);
                        }
                        if let Some(v) = *opt {
                            if done.flag {
                                total.sat_add_assign(wrap::do_fee2(
                                    state, v, order.time, *user, done.v, order.head, order.x20, flag,
                                ));
                            }
                        }
                        let block = wrap::get_block(state, order.time);
                        settle(&done, block)
                    })
                    .inspect(|_| ())
            })
            .collect()
    }
}
