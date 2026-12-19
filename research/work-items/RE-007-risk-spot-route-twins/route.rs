// SPDX-License-Identifier: MIT
//! Object-only ABI probe for the two #115 spot routing functions.
#![allow(dead_code)]
use std::mem::{offset_of, size_of, MaybeUninit as M};
// The two non-owning variants are a layout hypothesis. Only the sign of
// the first word distinguishes the owning case in this caller.
pub enum Extra {
    Present(Inputs),
    Absent,
    Other(u64),
}
type User = [u8; 20];
#[repr(C)]
pub struct State {
    unknown: [u64; 18],
    pairs: Vec<[[u64; 2]; 2]>,
}
#[repr(C)]
pub struct Order {
    head: [u64; 5],
    market: usize,
    side: bool,
    tail: M<[u8; 23]>,
}
#[repr(C)]
pub struct Inputs {
    rows: Vec<[u64; 9]>,
    other: Option<Vec<[u64; 4]>>,
    tail: M<[u64; 6]>,
}
#[repr(C, align(16))]
pub struct Reply {
    tag: u16,
    cause: M<u8>,
    tail: M<[u8; 109]>,
}
#[repr(u64)]
enum Kind {
    A,
    B,
}
#[repr(C)]
struct Row {
    kind: Kind,
    first: M<u64>,
    second: M<u64>,
    side: M<u8>,
    action: u8,
    details: M<[u8; 6]>,
    pair: M<[u64; 2]>,
    flag1: M<u8>,
    flag2: M<u8>,
    client: u8,
    id: M<[u8; 16]>,
}
// The first word of the nested enum occupies the order kind slot.
enum Choice {
    Change(Row, u64, u64, u64),
    Ordinary(bool),
}
type Plan = Option<Choice>;
#[repr(C)]
pub struct Adjusted {
    order: Replacement,
    extra: Extra,
    amounts: [u64; 3],
    user: User,
}
#[repr(C)]
pub struct Ordinary<'a> {
    order: Order,
    extra: Extra,
    user: &'a User,
    flag: &'a bool,
}
#[repr(C)]
pub struct Descriptor(u64, M<[u64; 11]>);
#[repr(C)]
pub struct TaggedUser(u8, User);
#[repr(C)]
pub struct Envelope<const N: usize>(M<[u8; N]>, Reply);
// Keep five observed call boundaries per function. No callee semantics
// are claimed for these forwarding functions.
macro_rules! boundary {
    ($name:ident,$ext:ident,($($arg:ident:$ty:ty),*) -> $out:ty) => {
        extern "Rust" {fn $ext($($arg:$ty),*) -> $out;}
        #[inline(never)]
        unsafe fn $name($($arg:$ty),*) -> $out { $ext($($arg),*) }
    }
}
boundary!(shortfall,prior,(u:User,o:&Order,e:&Extra,s:&mut State)->());
boundary!(plan,borrow,(o:&Order,u:User,s:&mut State)->Plan);
boundary!(adjust,place,(s:&mut State,a:Adjusted)->Reply);
#[repr(C, align(16))]
struct Feedback {
    tag: u16,
    cause: M<u8>,
    tail: M<[u8; 109]>,
}
boundary!(reset,guard,(s:&mut State,u:TaggedUser,r:Reply,loc:&std::panic::Location)->Feedback);
boundary!(direct,place0,(s:&mut State,u:User,tag:u64,t:u64,d:Descriptor,a:Ordinary,loc:&std::panic::Location)->Envelope<0>);
boundary!(prefixed,place16,(s:&mut State,u:User,tag:u64,t:u64,d:Descriptor,a:Ordinary,loc:&std::panic::Location)->Envelope<16>);
pub fn retain() {
    std::hint::black_box((
        shortfall as *const (),
        plan as *const (),
        direct as *const (),
        prefixed as *const (),
        reset as *const (),
        adjust as *const (),
    ));
}
#[inline(always)]
unsafe fn route<const N: usize>(
    o: Order,
    u: User,
    e: Extra,
    s: &mut State,
    place: unsafe fn(
        &mut State,
        User,
        u64,
        u64,
        Descriptor,
        Ordinary,
        &std::panic::Location,
    ) -> Envelope<N>,
) -> Reply {
    shortfall(u, &o, &e, s);
    let p = if matches!(e, Extra::Present(_)) {
        plan(&o, u, s)
    } else {
        None
    };
    let flag = if let Some(p) = p {
        match p {
            Choice::Ordinary(flag) => flag,
            Choice::Change(
                Row {
                    kind,
                    first,
                    second,
                    side,
                    action,
                    details: meta,
                    pair,
                    flag1,
                    flag2,
                    client: present,
                    id: orig,
                },
                a,
                b,
                c,
            ) => {
                let mut details = M::uninit();
                if action == 2 {
                    details = meta;
                }
                let mut id = M::uninit();
                let client = present == 1;
                if client {
                    id = orig;
                }
                let rep = Replacement {
                    kind,
                    first,
                    second,
                    side,
                    action,
                    details,
                    pair,
                    flag1,
                    flag2,
                    client,
                    id,
                };
                let a = Adjusted {
                    order: rep,
                    extra: e,
                    amounts: [a, b, c],
                    user: u,
                };
                let r = adjust(s, a);
                let Feedback { tag, cause, tail } =
                    reset(s, TaggedUser(1, u), r, std::panic::Location::caller());
                return if tag == 419 {
                    Reply {
                        tag: 241,
                        cause: M::new(12),
                        tail: M::uninit(),
                    }
                } else {
                    Reply { tag, cause, tail }
                };
            }
        }
    } else {
        false
    };
    let token = s.pairs[o.market][0][!o.side as usize];
    let d = Descriptor(2, M::uninit());
    let a = Ordinary {
        order: o,
        user: &u,
        extra: e,
        flag: &flag,
    };
    place(s, u, 1, token, d, a, std::panic::Location::caller()).1
}
#[repr(C)]
struct Replacement {
    kind: Kind,
    first: M<u64>,
    second: M<u64>,
    side: M<u8>,
    action: u8,
    details: M<[u8; 6]>,
    pair: M<[u64; 2]>,
    flag1: M<u8>,
    flag2: M<u8>,
    client: bool,
    id: M<[u8; 16]>,
}
// Both entry points require the unlinked providers to honor the modeled
// layouts, valid discriminants, borrows and ownership transfers.
#[no_mangle]
pub unsafe fn route0(o: Order, u: User, e: Extra, s: &mut State) -> Reply {
    route(o, u, e, s, direct)
}
#[no_mangle]
pub unsafe fn route16(o: Order, u: User, e: Extra, s: &mut State) -> Reply {
    route(o, u, e, s, prefixed)
}
const _: () = {
    assert!(
        size_of::<Order>() == 72
            && offset_of!(Order, market) == 40
            && offset_of!(Order, side) == 48
    );
    assert!(size_of::<Extra>() == 96 && offset_of!(Inputs, other) == 24);
    assert!(size_of::<Plan>() == 96 && size_of::<Row>() == 72);
    assert!(
        offset_of!(Row, action) == 25 && offset_of!(Row, client) == 50 && offset_of!(Row, id) == 51
    );
    assert!(
        offset_of!(Adjusted, extra) == 72
            && offset_of!(Adjusted, amounts) == 168
            && offset_of!(Adjusted, user) == 192
    );
    assert!(offset_of!(Ordinary, user) == 168 && offset_of!(Ordinary, flag) == 176);
    assert!(size_of::<Reply>() == 112 && size_of::<Feedback>() == 112);
    assert!(offset_of!(Envelope<0>, 1) == 0 && offset_of!(Envelope<16>, 1) == 16);
};

fn main() {
    retain();
    std::hint::black_box((route0 as *const (), route16 as *const ()));
}

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
