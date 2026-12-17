// SPDX-License-Identifier: MIT
// Near-miss model for the perp book request closure 0x2c3cf30 (twins 0x5598040/0x559cd60 untested).
// Not part of the census build: variants.py inserts it into lib_pie.rs (perpreq_variants.json).

/// `l1/src/books.rs:19:47` via the inlined perp cursor: perp book request closure on `ExM`
/// (`0x2c3cb80`). The closure environment is taken by value: a 0x48-byte request, a 0x60-byte
/// owned part (two vectors), `&asset` and `&user` (20 B). Same depth counter and cursor as
/// `perp_op`; the book callee gets `(book, request, user, owned part, exchange, &mut pending)`
/// and returns `Result<Pay, Fail>`; the pending vector is flushed with the dex index; `Ok`
/// maps to response 0xc8 with the wire asset id, `Err` to response 0x1a2.
pub mod perp_req {
    use crate::cursor::{Book, ExM, PerpDex};
    use crate::err::L1Err;
    use crate::perp_op::with_depth;
    use ob_stubs::{OuterDiff2b8, OuterDiff2c8};

    #[repr(C)]
    pub struct Req {
        pub a: [u64; 8],
        pub b: u64,
    }
    pub struct O1 {
        pub v: Vec<[u64; 9]>,
        pub w: Option<Vec<[u64; 4]>>,
        pub x: [u64; 2],
    }
    #[repr(C)]
    pub struct Owned {
        pub o1: O1,
        pub o2: [u64; 2],
        pub o3: [u64; 2],
    }
    const _: [(); 0x60] = [(); core::mem::size_of::<Owned>()];

    #[repr(C)]
    pub struct Env<'a> {
        pub ra: [u64; 8],
        pub rb: u64,
        pub o1: O1,
        pub o2: [u64; 2],
        pub o3: [u64; 2],
        pub asset: &'a usize,
        pub user: &'a [u8; 20],
    }

    #[repr(C)]
    pub struct Head {
        pub s: Vec<String>,
        pub x: [u64; 2],
    }
    #[repr(C)]
    pub struct Fail {
        pub head: Head,
        pub tail: [u64; 6],
    }

    #[repr(u16)]
    pub enum Resp {
        Pad([u128; 6]) = 0,
        Done(u32, Pay) = 0xc8,
        Failed(Head, [u64; 6]) = 0x1a2,
    }

    #[repr(C)]
    pub struct Pay {
        pub k: u64,
        pub s: String,
    }

    pub enum Reply {
        Resp(Resp),
        Other(Resp),
    }

    /// Wire asset id: perp dex 0 keeps the local index, dexes below 9990 are offset by 100000.
    #[inline]
    pub fn wire_id(a: usize) -> u32 {
        if a / 10000 == 0 { a as u32 } else if a > 99_899_999 { u32::MAX } else { (a + 100000) as u32 }
    }

    /// Book callee placeholder (target 0x23ea310).
    #[inline(never)]
    pub fn book_req(b: &Book, r: Req, u: [u8; 20], o: Owned, ex: &ExM, ev: &mut Vec<OuterDiff2c8>) -> Result<Pay, Fail> {
        if core::hint::black_box(r.b) == 0xff {
            panic!("book req");
        }
        core::hint::black_box((b, u, o, ex, ev));
        core::hint::black_box(Ok(Pay { k: 0, s: String::new() }))
    }

    /// Pending-event flush placeholder (target 0x2419810).
    #[inline(never)]
    pub fn flush(ev: Vec<OuterDiff2c8>, dex: usize, ex: &ExM) {
        if core::hint::black_box(dex) == 0xff {
            panic!("flush");
        }
        core::hint::black_box((ev, ex));
    }

    #[inline(never)]
    fn ob_perp_req_t2c3cf30(env: Env<'_>, ex: &ExM) -> Resp {
        let d = &ex.depth;
        d.set(d.get().saturating_add(1));
        let (book, mut pending) = {
            let asset = *env.asset;
            let dex: &PerpDex = ex.perp_dexes.get(asset / 10_000).ok_or(L1Err::UnknownPdi).unwrap();
            let local = asset % 10_000;
            let scratch: Vec<OuterDiff2b8> = Vec::new();
            let book = dex.books.get(local).unwrap();
            let pending: Vec<OuterDiff2c8> = Vec::new();
            drop(scratch);
            (book, pending)
        };
        let r = book_req(book, Req { b: env.rb, a: env.ra }, *env.user, Owned { o3: env.o3, o2: env.o2, o1: env.o1 }, ex, &mut pending);
        let di = *env.asset / 10_000;
        flush(pending, di, ex);
        let out = r.map_or_else(|e| Resp::Failed(e.head, e.tail), |p| Resp::Done(wire_id(*env.asset), p));
        d.set(d.get().saturating_sub(1));
        out
    }

    /// Local caller (keeps the request internal and out of line).
    #[inline(never)]
    pub fn drive(envs: Vec<Env<'_>>, ex: &ExM, sink: &mut Pay) {
        for e in envs.into_iter() {
            if let Resp::Done(_, p) = ob_perp_req_t2c3cf30(e, ex) {
                *sink = p;
            }
        }
    }
}
