//! RE-006 #3915. Linux x86-64 #115 spot order insertion.
//! The comparison links this standalone method to the verified ELF helper
//! map, loaded only by the repository's offline x86 interpreter.
//! The generic book routines and memory ABI are shared with the MIT
//! perpetual insertion reconstruction in RE-006-i3915-perploop.
#![no_std]

use core::{cell::UnsafeCell, mem::MaybeUninit, ptr};

const NONE: u64 = 1 << 63;
const OK: u64 = NONE + 27;
const LEVEL: usize = 0x88;
const ORDER: usize = 0x110;
const FILL: usize = 0x288;
const EVENT: usize = 0x2c8;
const CORE: usize = 0xb8;

// Untyped storage at the machine ABI. A discontinued union arm, padding, or a
// withdrawn pointer may be uninitialized. Only read the fields of a live arm.
#[repr(transparent)]
#[derive(Copy, Clone, PartialEq, Eq)]
struct P(*mut u8);
const NULL: P = P(ptr::null_mut());
const EMPTY: P = P(ptr::without_provenance_mut(8));

#[repr(C, align(8))]
struct Storage<const N: usize>(UnsafeCell<[MaybeUninit<u8>; N]>);
impl<const N: usize> Storage<N> {
    #[inline(always)]
    fn new() -> Self {
        Storage(UnsafeCell::new([MaybeUninit::uninit(); N]))
    }
    #[inline(always)]
    fn p(&self) -> P {
        P(self.0.get().cast())
    }
}
impl P {
    #[inline(always)]
    fn at(self, offset: usize) -> P {
        P(self.0.wrapping_add(offset))
    }
    #[inline(always)]
    unsafe fn get<T: Copy>(self, offset: usize) -> T {
        self.at(offset).0.cast::<T>().read_unaligned()
    }
    #[inline(always)]
    unsafe fn put<T>(self, offset: usize, value: T) {
        self.at(offset).0.cast::<T>().write_unaligned(value);
    }
    #[inline(always)]
    unsafe fn p(self, offset: usize) -> P {
        self.get(offset)
    }
    #[inline(always)]
    unsafe fn q(self, offset: usize) -> u64 {
        self.get(offset)
    }
    #[inline(always)]
    unsafe fn d(self, offset: usize) -> u32 {
        self.get(offset)
    }
    #[inline(always)]
    unsafe fn w(self, offset: usize) -> u16 {
        self.get(offset)
    }
    #[inline(always)]
    unsafe fn b(self, offset: usize) -> u8 {
        self.get(offset)
    }
    #[inline(always)]
    unsafe fn copy(self, src: P, n: usize) {
        ptr::copy_nonoverlapping(src.0.cast::<MaybeUninit<u8>>(), self.0.cast(), n);
    }
    // Exchange fields below +0x7c0 are common. The second layout inserts
    // 0xb70 bytes immediately before the clearinghouse vector.
    #[inline(always)]
    fn field(self, offset: usize) -> P {
        self.at(offset
            + if cfg!(wide) && offset >= 0x7c0 {
                0xb70
            } else {
                0
            })
    }
}

#[repr(C)]
#[derive(Copy, Clone)]
struct Pair(P, P);

#[repr(C)]
#[derive(Copy, Clone)]
struct VecHeader {
    cap: u64,
    data: P,
    len: u64,
}
impl VecHeader {
    const EMPTY: Self = Self {
        cap: 0,
        data: EMPTY,
        len: 0,
    };
    #[inline(always)]
    unsafe fn release(self, stride: u64) {
        if self.cap != 0 {
            free(self.data, self.cap * stride, 0);
        }
    }
    #[inline(always)]
    unsafe fn clone_exact(self, stride: u64) -> Self {
        let (bytes, carry) = self.len.overflowing_mul(stride);
        if carry || bytes > (i64::MAX as u64 & !7) {
            alloc_failure(0, bytes)
        }
        if bytes == 0 {
            return Self::EMPTY;
        }
        let data = alloc(bytes);
        if data == NULL {
            alloc_failure(8, bytes)
        }
        data.copy(self.data, bytes as usize);
        Self {
            cap: self.len,
            data,
            len: self.len,
        }
    }
    #[inline(always)]
    unsafe fn row(self, n: u64, stride: usize) -> P {
        self.data.at(n as usize * stride)
    }
}

type Grow = unsafe extern "C-unwind" fn(P);
#[inline(always)]
unsafe fn append(vec: P, stride: usize, grow: Grow) -> P {
    let n = vec.q(16);
    if n == vec.q(0) {
        grow(vec);
    }
    vec.put(16, n + 1);
    vec.p(8).at(n as usize * stride)
}

// Helper ABI names describe the observed operations. Parameters that are
// opaque here stay opaque. Pair returns occupy rax and rdx. The priority
// timeout at link_rest goes in xmm0 independently of the pointer arguments.
extern "C-unwind" {
    fn alloc(n: u64) -> P;
    fn free(p: P, bytes: u64, flags: u64);
    fn alloc_failure(align: u64, bytes: u64) -> !;
    fn drop_core(core: P);
    fn drop_sweep(sweep: P);
    fn drop_step(step: P);
    fn clone_builder_rows(out: P, source: P);
    fn grow_removals(vec: P);
    fn grow_cancels(vec: P);
    fn grow_fills(vec: P);
    fn grow_deferred(vec: P);
    fn grow_events(vec: P);
    fn quote_flag(house: P, asset: u64) -> u8;
    fn pair_status(house: P, asset: u64) -> u8;
    fn minimum(out: P, house: P, request: P);
    fn top_prices(out: P, halves: P, book: P);
    fn display_prices(out: P, prices: P, book: P, meta: P);
    fn level_tree_next(iter: P) -> Pair;
    fn trigger_tree_next(iter: P) -> Pair;
    fn tick_size(meta: P, asset: u64, price: u64) -> core::num::NonZeroU64;
    fn level_iter(out: P, half: P);
    fn level_next(iter: P) -> Pair;
    fn price_allowed(house: P, policy: u8, asset: u64, side: u8, price: u64, time: P) -> u8;
    fn ledger_lookup(users: P, user: P) -> P;
    fn pair_totals(out: P, tokens: P, user: P);
    fn initialise_once(flag: P, force: u8, init: P, table: P, location: P);
    fn user_lookup(users: P, user: P) -> P;
    fn shared_group(user: P) -> u8;
    fn fee_request(out: P, house: P, request: P);
    fn spendable(house: P, user: P, asset: u64, side: u8, price: u64) -> Pair;
    fn participant(out: P, args: P, side: u32);
    fn spent_token(out: P, meta: P, asset: u64, side: u8, price: u64, lots: u64);
    fn add_hold(house: P, user: P, token: u64, amount: u64) -> u8;
    fn drop_fill(fill: P);
    fn drop_participant(pair: P);
    fn apply_fill(house: P, policy: u8, fill: P, fees: P);
    fn resize(order: P, asset: u64, size: u64, journal: P, count: P, level: P);
    fn insert_user(set: P, user: P);
    fn deferred_entry(out: P, by_owner: P, user: P);
    fn deferred_get(entry: P) -> P;
    fn release_prior(book: P, user: P, oid: u64);
    fn removal_set(out: P, start: P, end: P);
    fn drop_removal_set(set: P);
    fn release_links(book: P, user: P, oid: u64, keys: P, height: P, exchange: P, journal: P);
    fn finish_maker(book: P, oid: u64, user: P, exchange: P, journal: P, code: u8);
    fn cancel(book: P, user: P, oid: u64, exchange: P, journal: P, code: u8);
    fn capacity_check(out: P, exchange: P, variant: P);
    fn reserve(out: P, market: P, asset: u64, row: P);
    fn link_rest(book: P, row: P, clock: P, journal: P, timeout: f64) -> u64;
    fn record_oid(out: P, book: P, oid: u64, slot: u64);
    fn record_client(index: P, user: P, oid: u64, id: P);
    fn user_entry(out: P, map: P, user: P);
    fn user_get(entry: P) -> P;
    fn record_slot(index: P, slot: u64);
    fn increment_open(user: P, kind: u64, exchange: P);
    fn push_reduce(queue: P, oid: u64);
    fn describe(out: P, book: P, row: P, info: P);
    fn filter_reduce(out: P, args: P);
    fn find_oid(book: P, oid: u64) -> Pair;
    fn drop_user_set(set: P);
    fn log_overflow(kind: u64, site: P);
    fn missing(location: P) -> !;
    fn bounds(index: u64, length: u64, location: P) -> !;
    fn assertion(text: P, length: u64, location: P) -> !;
    static NO_HEAD: u8;
    static BAD_SLOT: u8;
    static BAD_INDEX: u8;
    static NO_PARENT: u8;
    static ZERO_SIZE: u8;
    static ZERO_SIZE_TEXT: u8;
    static SIZE_SUB: u8;
    static SIZE_ADD: u8;
    static REST_SUB: u8;
    static BAD_ASSET: u8;
    static BAD_NOTIONAL: u8;
    static mut DEFAULT_BALANCE: u8;
    static mut DEFAULT_BALANCE_ONCE: u8;
    static BALANCE_VTABLE: u8;
    static BALANCE_SITE: u8;
    static mut DEFAULT_ORDER: u8;
    static mut DEFAULT_ORDER_ONCE: u8;
    static ORDER_VTABLE: u8;
    static ORDER_SITE: u8;
}
macro_rules! site {
    ($s:ident) => {
        P(ptr::addr_of!($s).cast_mut())
    };
}

#[inline(always)]
unsafe fn subtract(a: u64, b: u64, at: P) -> u64 {
    a.checked_sub(b).unwrap_or_else(|| {
        log_overflow(0, at);
        0
    })
}
#[inline(always)]
unsafe fn add(a: u64, b: u64, at: P) -> u64 {
    a.checked_add(b).unwrap_or_else(|| {
        log_overflow(0, at);
        u64::MAX
    })
}

struct Context {
    out: P,
    book: P,
    request: P,
    exchange: P,
    events: P,
    priority: u32,
    score: u32,
    user: P,
    side: u8,
    tif: u8,
    limit: u64,
    reduce: u8,
    immediate: bool,
    prior: bool,
}

impl Context {
    #[inline(always)]
    fn house(&self) -> P {
        self.exchange.at(0x80)
    }

    #[inline(always)]
    fn meta(&self) -> P {
        self.exchange.at(0x90)
    }

    #[inline(always)]
    unsafe fn price_ok(&self, asset: u64, px: u64) -> bool {
        let clock = Storage::<12>::new();
        clock.p().copy(self.exchange.at(0x60), 12);
        price_allowed(
            self.house(),
            self.exchange.field(0xb9a).b(0),
            asset,
            self.side,
            px,
            clock.p(),
        ) != 0
    }

    #[inline(always)]
    unsafe fn init_if_needed(&self, data: P, flag: P, table: P, location: P) {
        if flag.d(0) != 0 {
            let mut slot = data;
            let mut object = P(ptr::from_mut(&mut slot).cast());
            initialise_once(
                flag,
                1,
                P(ptr::from_mut(&mut object).cast()),
                table,
                location,
            );
        }
    }

    // These lookups still run for a reduce-only spot order, although this
    // caller never reads the returned pair. The default is forced eagerly.
    #[inline(always)]
    unsafe fn observe(&self, asset: u64, user: P) {
        let account = ledger_lookup(self.exchange.at(0x3f0), user);
        let fallback = site!(DEFAULT_BALANCE);
        self.init_if_needed(
            fallback,
            site!(DEFAULT_BALANCE_ONCE),
            site!(BALANCE_VTABLE),
            site!(BALANCE_SITE),
        );
        let n = self.meta().q(16);
        if asset >= n {
            bounds(asset, n, site!(BAD_ASSET))
        }
        let tokens = Storage::<16>::new();
        tokens
            .p()
            .copy(self.meta().p(8).at(asset as usize * 32), 16);
        let result = Storage::<32>::new();
        pair_totals(
            result.p(),
            tokens.p(),
            if account == NULL { fallback } else { account },
        );
    }

    #[inline(always)]
    unsafe fn asset(&self) -> u64 {
        self.book.q(0x110)
    }
    #[inline(always)]
    unsafe fn user_state(&self, user: P) -> P {
        let tmp = Storage::<0x100>::new();
        user_entry(tmp.p(), self.book.at(0xe8), user);
        user_get(tmp.p())
    }
    #[inline(always)]
    unsafe fn opposite(&self) -> P {
        self.book.at(0xa8 + 32 * (self.side ^ 1) as usize)
    }
    #[inline(always)]
    fn crosses(&self, best: u64) -> bool {
        if self.side == 0 {
            best <= self.limit
        } else {
            best >= self.limit
        }
    }
    #[inline(always)]
    unsafe fn prior_oid(&self) -> u64 {
        self.request.q(0xc0)
    }
    #[inline(always)]
    unsafe fn reject(&self, tag: u64) {
        self.out.put(0, NONE);
        self.out.put(8, tag);
    }
    #[inline(always)]
    unsafe fn reject_record(&self, obj: P) {
        self.out.put(0, NONE);
        self.out.at(8).copy(obj, 32);
    }
}

// Ring maps split the logical data at the allocation boundary. The tree arm
// keeps the root, height and length in the last three words instead.
#[inline(always)]
unsafe fn ranges(map: P, width: usize) -> [P; 4] {
    let cap = map.q(0);
    let data = map.p(8);
    let n = map.q(24);
    let mut head = if n == 0 { 0 } else { map.q(16) };
    if head >= cap {
        head -= cap;
    }
    let first = n.min(cap - head);
    [
        data.at(head as usize * width),
        data.at((head + first) as usize * width),
        data,
        data.at((n - first) as usize * width),
    ]
}
#[repr(C)]
struct Cursor {
    mode: u64,
    chunks: [P; 4],
    back: [P; 3],
    remaining: u64,
}
impl Cursor {
    #[inline(always)]
    unsafe fn new(map: P, width: usize) -> Self {
        if map.q(0) == NONE {
            let root = map.p(8);
            let height = map.q(16);
            let count = if root == NULL { 0 } else { map.q(24) };
            let h = P(ptr::without_provenance_mut(height as usize));
            Self {
                mode: (root != NULL) as u64,
                chunks: [
                    NULL,
                    root,
                    h,
                    P(ptr::without_provenance_mut((root != NULL) as usize)),
                ],
                back: [NULL, root, h],
                remaining: count,
            }
        } else {
            let chunks = ranges(map, width);
            Self {
                mode: 2,
                back: [NULL, chunks[1], chunks[2]],
                chunks,
                remaining: 0,
            }
        }
    }
    #[inline(always)]
    unsafe fn next<const WIDTH: usize>(&mut self) -> Pair {
        if self.mode != 2 {
            let p = P(ptr::from_mut(self).cast());
            return if WIDTH == LEVEL {
                level_tree_next(p)
            } else {
                trigger_tree_next(p)
            };
        }
        if self.chunks[0] == self.chunks[1] {
            self.chunks.swap(0, 2);
            self.chunks.swap(1, 3);
            if self.chunks[0] == self.chunks[1] {
                return Pair(NULL, NULL);
            }
        }
        let key = self.chunks[0];
        self.chunks[0] = key.at(WIDTH);
        Pair(key, key.at(8))
    }
}

struct Admitted {
    lots: u64,
    original: u64,
}
impl Context {
    #[inline(always)]
    unsafe fn admit(&self) -> Option<Admitted> {
        let asset = self.asset();
        if quote_flag(self.house(), asset) != 0 {
            self.reject(NONE + 23);
            return None;
        }
        let top = Cursor::new(self.opposite(), LEVEL).next::<LEVEL>().0;
        let crosses = top != NULL && self.crosses((top.q(0) as i64).unsigned_abs());
        let prices = Storage::<16>::new();
        match self.tif {
            0 => {
                if crosses {
                    top_prices(prices.p(), self.book.at(0xa8), self.book);
                    display_prices(self.out.at(16), prices.p(), self.book, self.meta());
                    self.reject(NONE + 6);
                    return None;
                }
            }
            1 | 3 | 4 => {
                if !crosses {
                    self.reject(NONE + 8);
                    return None;
                }
            }
            2 => (),
            _ => core::hint::unreachable_unchecked(), // valid TIF is an ABI precondition
        }
        if self.priority != 0 && self.tif != 1 {
            if self.tif != 0 || self.exchange.field(0xa70).b(0) == 0 {
                self.reject(NONE + 25);
                return None;
            }
            if self.reduce != 0 {
                self.reject(NONE + 26);
                return None;
            }
        }
        if self.reduce != 0 {
            self.observe(asset, self.user);
            self.reject(NONE + 5);
            return None;
        }
        if self.request.q(0) == 0 {
            assertion(site!(ZERO_SIZE_TEXT), 29, site!(ZERO_SIZE))
        }
        let lots = self.request.q(8);
        let px = self.limit;
        if px > 1_000_000_000_000_000 || px % tick_size(self.meta(), asset, px).get() != 0 {
            self.reject(NONE);
            return None;
        }
        match pair_status(self.house(), asset) {
            1 => {
                self.reject(NONE + 20);
                return None;
            }
            2 => (),
            _ => {
                let validation = Storage::<64>::new();
                let r = validation.p();
                top_prices(r, self.book.at(0xa8), self.book);
                r.put(16, asset);
                r.put(24, lots);
                r.put(32, px);
                r.at(40).copy(self.user, 20);
                r.put(60, self.side);
                r.put(61, 1u8);
                let result = Storage::<32>::new();
                minimum(result.p(), self.house(), r);
                if result.p().q(0) != OK {
                    self.reject_record(result.p());
                    return None;
                }
            }
        }
        Some(Admitted {
            lots,
            original: lots,
        })
    }
}

// Own a target-layout value until a successful move. The argument is always
// a storage address, never an instruction address. This also makes the
// cleanup edges explicit when compiling with -C panic=unwind.
struct Guard(P, unsafe extern "C-unwind" fn(P));
impl Drop for Guard {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { (self.1)(self.0) }
    }
}
impl Guard {
    #[inline(always)]
    fn moved(self) {
        core::mem::forget(self)
    }
}

struct BufferOwner(VecHeader, u64);
impl Drop for BufferOwner {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { self.0.release(self.1) }
    }
}

#[inline(always)]
unsafe fn clone_core(dst: P, src: P) {
    dst.copy(src, CORE);
    let children = BufferOwner(src.get::<VecHeader>(0x30).clone_exact(8), 8);
    if src.q(0x58) != NONE {
        dst.put(0x58, src.get::<VecHeader>(0x58).clone_exact(32));
    }
    dst.put(0x30, children.0);
    core::mem::forget(children);
}
#[inline(always)]
unsafe fn clone_builder(dst: P, src: P) {
    if src.q(0) == NONE {
        dst.put(0, NONE);
    } else {
        dst.at(24).copy(src.at(24), 28);
        clone_builder_rows(dst, src);
    }
}

// Layout of the accumulator returned by the sweep (0xb8). "closed" is the
// vector of OID, owner, disposition tuples, distinct from deferred cancels.
// The target initializes tracking to None and the second set to empty.
// Both guarded traversals remain in the observed body.
#[repr(C)]
struct Sweep {
    track: u64,
    affected: [u64; 3],
    closed: VecHeader,
    fills: VecHeader,
    cancels: VecHeader,
    deferred: [u64; 4],
    remaining: u64,
    filled: u64,
    flipped: [u64; 3],
    rest: u8,
}
const _: () = assert!(core::mem::size_of::<Sweep>() == 0xb8);
impl Sweep {
    #[inline(always)]
    fn new(lots: u64, rest: bool) -> Self {
        Self {
            track: 0,
            affected: [0; 3],
            closed: VecHeader::EMPTY,
            fills: VecHeader::EMPTY,
            cancels: VecHeader::EMPTY,
            deferred: [0, 8, 0, 0],
            remaining: lots,
            filled: 0,
            flipped: [0; 3],
            rest: rest as u8,
        }
    }
    #[inline(always)]
    unsafe fn close(&mut self, oid: u64, user: P, disposition: u8) {
        let p = append(P(ptr::addr_of_mut!(self.closed).cast()), 32, grow_removals);
        p.put(0, oid);
        p.at(8).copy(user, 20);
        p.put(28, disposition);
    }
    #[inline(always)]
    unsafe fn cancel_maker(&mut self, maker: P, code: u8) {
        let p = append(P(ptr::addr_of_mut!(self.cancels).cast()), 40, grow_cancels);
        p.put(0, maker.q(0xf0));
        p.at(8).copy(maker.at(0xf8), 20);
        p.put(32, code);
    }
    #[inline(always)]
    unsafe fn defer_oid(&mut self, maker: P) {
        let entry = Storage::<0x100>::new();
        deferred_entry(
            entry.p(),
            P(ptr::addr_of_mut!(self.deferred).cast()),
            maker.at(0xf8),
        );
        append(deferred_get(entry.p()), 8, grow_deferred).put(0, maker.q(0xf0));
    }
    #[inline(always)]
    unsafe fn touch(&mut self, user: P) {
        if self.track == 1 {
            insert_user(P(ptr::addr_of_mut!(self.affected).cast()), user);
        }
    }
}
impl Drop for Sweep {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { drop_sweep(P(ptr::from_mut(self).cast())) }
    }
}

// Inputs to 0x50bd800 / 0x50be510, in the order captured by the closure.
// The slot choice is determined by the resting side. The taker supplies
// the other slot, including the optional priority and client ID.
#[repr(C)]
struct Participants {
    users: P,
    house: P,
    asset: P,
    maker: P,
    priority: P,
    price: P,
    quantity: P,
    exchange: P,
    taker_id: P,
    action: P,
    client: P,
    builder: P,
}

impl Context {
    #[inline(always)]
    unsafe fn request_fees(&self, asset: u64, user: P, builder: P, side: u8, taker: bool) {
        let input = Storage::<56>::new();
        let p = input.p();
        p.put(0, if builder.q(0) == NONE { NULL } else { builder });
        p.put(8, asset);
        p.put(16, 1_000_000_000u64);
        p.put(24, self.exchange.field(0x7d8));
        p.at(32).copy(user, 20);
        p.put(52, self.exchange.field(0xb9a).b(0));
        p.put(53, taker as u8);
        p.put(54, side);
        let response = Storage::<0xa0>::new();
        let rows = response.p().at(40);
        fee_request(response.p(), self.house(), p);
        if (rows.q(0) as i64) > 0 {
            free(rows.p(8), rows.q(0) * 32, 0);
        }
    }

    // Produce the 0x2b8-byte maker result. The cap adjustment at +0x2a8
    // precedes the fill. A positive cap still permits settlement when the
    // accompanying reason is 18.
    #[inline(always)]
    unsafe fn quote(&self, result: P, asset: u64, maker: P, taker: P, lots: u64) {
        result.put(0, 2u32);
        result.put(0x288, OK);
        result.put(0x2a8, lots);
        result.put(0x2b0, 3u8);
        if lots == 0 {
            return;
        }
        let own = maker.at(0xf8);
        let other = taker.at(0x60);
        if own.get::<[u8; 20]>(0) == other.get::<[u8; 20]>(0)
            || (shared_group(other) != 0 && shared_group(own) != 0)
        {
            result.put(0x2b0, 2u8);
            return;
        }
        if maker.b(0xc0) != 0 {
            self.observe(asset, own);
            self.init_if_needed(
                site!(DEFAULT_ORDER),
                site!(DEFAULT_ORDER_ONCE),
                site!(ORDER_VTABLE),
                site!(ORDER_SITE),
            );
            result.put(0x2b0, 1u8);
            return;
        }
        let mut quantity = lots.min(maker.q(0xe0));
        if quantity == 0 {
            return;
        }
        let price = taker.q(0x50);
        self.request_fees(asset, own, maker.at(0x78), self.side ^ 1, false);
        self.request_fees(asset, other, taker.at(0x10), self.side, true);
        let Pair(has, limit) = spendable(self.house(), other, asset, self.side, price);
        let can_spend = limit.0.addr() as u64;
        if has.0.addr() == 1 && can_spend < quantity {
            result.put(0x288, NONE + 18);
            result.put(0x2a8, can_spend);
            quantity = can_spend;
            if quantity == 0 {
                return;
            }
        }

        let users = Storage::<40>::new();
        let side = (self.side as usize) * 20;
        users.p().at(side).copy(other, 20);
        users.p().at(20 - side).copy(own, 20);
        let mut args = Participants {
            users: users.p(),
            house: self.house(),
            asset: P(ptr::addr_of!(asset).cast_mut().cast()),
            maker,
            priority: taker.at(0x48),
            price: P(ptr::addr_of!(price).cast_mut().cast()),
            quantity: P(ptr::addr_of!(quantity).cast_mut().cast()),
            exchange: self.exchange,
            taker_id: taker.at(0x58),
            action: taker,
            client: taker.at(0x75),
            builder: taker.at(0x10),
        };
        let a = P(ptr::from_mut(&mut args).cast());
        participant(result, a, 0);
        let first = Guard(result, drop_participant);
        participant(result.at(0x128), a, 1);
        first.moved();
        let gross = price.checked_mul(quantity);
        if !matches!(gross, Some(n) if n<=NONE-2) {
            drop_fill(result);
            missing(site!(BAD_NOTIONAL))
        }
        if result.q(0) == 2 {
            missing(site!(BAD_NOTIONAL))
        }
        result.put(0x250, price);
        result.put(0x258, asset);
        result.put(0x260, quantity);
        result.put(0x268, gross.unwrap_unchecked());
        result.put(0x270, 0u64);
        result.at(0x278).copy(self.exchange.at(0x60), 12);
        result.put(0x284, self.side);
    }

    #[inline(always)]
    unsafe fn fill(&self, sweep: &mut Sweep, maker: P, level: P, record: P) -> bool {
        let owned = Guard(record, drop_fill);
        let payment = Storage::<24>::new();
        let asset = record.q(0x258);
        spent_token(
            payment.p(),
            self.meta(),
            asset,
            record.b(0x284) ^ 1,
            record.q(0x250),
            record.q(0x260),
        );
        if payment.p().q(8) != 1
            || add_hold(self.house(), self.user, payment.p().q(0), payment.p().q(16)) == 0
        {
            return false;
        }
        apply_fill(
            self.house(),
            self.exchange.field(0xb9a).b(0),
            record,
            self.exchange.field(0x7d8),
        );
        let qty = record.q(0x260);
        resize(
            maker,
            record.q(0x258),
            subtract(maker.q(0xe0), qty, site!(SIZE_SUB)),
            self.events,
            self.book.at(0x118),
            level,
        );
        sweep.remaining = subtract(sweep.remaining, qty, site!(SIZE_SUB));
        sweep.filled = add(sweep.filled, qty, site!(SIZE_ADD));
        sweep.touch(record.at(0x100));
        sweep.touch(record.at(0x228));
        if maker.q(0xe0) == 0 {
            sweep.close(maker.q(0xf0), maker.at(0xf8), 0);
        }
        self.book.put(0x108, record.q(0x250));
        append(P(ptr::addr_of_mut!(sweep.fills).cast()), FILL, grow_fills).copy(record, FILL);
        owned.moved();
        true
    }

    #[inline(always)]
    unsafe fn sweep(&self, admitted: &Admitted, oid: u64) -> Option<Sweep> {
        let req = self.request;
        let quote = Storage::<0x88>::new();
        let taker = quote.p();
        taker.put(0, (req.d(0x48) == 9) as u64);
        taker.at(8).copy(req.at(0x50), 8);
        clone_builder(taker.at(0x10), req.at(0x58));
        let _builder = if taker.q(0x10) != NONE {
            Some(BufferOwner(taker.get(0x10), 32))
        } else {
            None
        };
        taker.put(0x48, self.priority);
        taker.put(0x4c, self.score);
        taker.put(0x58, oid);
        taker.at(0x60).copy(self.user, 20);
        taker.put(0x74, self.side);
        taker.at(0x75).copy(req.at(0xa1), 17);

        let mut result = Sweep::new(admitted.lots, !self.immediate);
        let asset = self.asset();
        let levels = Storage::<72>::new();
        level_iter(levels.p(), self.opposite());
        'market: loop {
            let Pair(key, level) = level_next(levels.p());
            if key == NULL {
                break;
            }
            let px = (key.q(0) as i64).unsigned_abs();
            if !self.crosses(px) {
                break;
            }
            if !self.price_ok(asset, px) {
                if result.fills.len == 0 {
                    self.reject(NONE + 19);
                    return None;
                }
                result.rest = 0;
                if self.prior {
                    release_prior(self.book, self.user, self.prior_oid());
                }
                return Some(result);
            }
            taker.put(0x50, px);
            if level.b(0) == 0 {
                missing(site!(NO_HEAD))
            }
            let mut slot = level.q(8);
            loop {
                let maker = self.slot(slot);
                if maker == NULL {
                    missing(site!(BAD_SLOT))
                }
                let row = Storage::<0x2b8>::new();
                self.quote(row.p(), asset, maker, taker, result.remaining);
                let status = row.p().b(0x2b0);
                if status == 0 {
                    let guard = Guard(row.p(), drop_step);
                    user_lookup(self.exchange.field(0x968), maker.at(0xf8));
                    guard.moved();
                }
                result.remaining = row.p().q(0x2a8);
                if row.p().d(0) != 2 && !self.fill(&mut result, maker, level, row.p()) {
                    // A failed reservation advances directly to the next
                    // level. It skips both maker disposition and error exit.
                    if result.remaining != 0 {
                        continue 'market;
                    }
                    result.rest = 0;
                    if self.prior {
                        result.close(self.prior_oid(), self.user, 1);
                    }
                    break 'market;
                }
                match status {
                    0 => result.close(maker.q(0xf0), maker.at(0xf8), 2),
                    1 => result.cancel_maker(maker, 10),
                    2 => result.cancel_maker(maker, 9),
                    3 => (),
                    _ => core::hint::unreachable_unchecked(),
                }
                if status != 3 {
                    result.defer_oid(maker);
                }
                let error = row.p().at(0x288);
                if error.q(0) != OK {
                    if result.fills.len == 0 {
                        self.reject_record(error);
                        return None;
                    }
                    if (error.q(0) as i64) > 0 {
                        free(error.p(8), error.q(0), 0);
                    }
                    if result.remaining != 0 {
                        continue 'market;
                    }
                }
                if result.remaining == 0 {
                    result.rest = 0;
                    if self.prior {
                        result.close(self.prior_oid(), self.user, 1);
                    }
                    break 'market;
                }
                if maker.b(16) == 0 {
                    continue 'market;
                }
                slot = maker.q(24);
            }
        }
        if self.immediate && self.prior {
            result.close(self.prior_oid(), self.user, 1);
        }
        Some(result)
    }

    #[inline(always)]
    unsafe fn pending_releases(&self, sweep: &Sweep, prior_only: bool) {
        let set = Storage::<24>::new();
        removal_set(
            set.p(),
            sweep.closed.data,
            sweep.closed.row(sweep.closed.len, 32),
        );
        let _set = Guard(set.p(), drop_removal_set);
        let keys = set.p().p(0);
        let height = set.p().p(8);
        if prior_only {
            release_links(
                self.book,
                self.user,
                self.prior_oid(),
                keys,
                height,
                self.exchange,
                self.events,
            );
            return;
        }
        for i in 0..sweep.closed.len {
            let record = sweep.closed.row(i, 32);
            let oid = record.q(0);
            let user = record.at(8);
            release_links(
                self.book,
                user,
                oid,
                keys,
                height,
                self.exchange,
                self.events,
            );
            match record.b(28) {
                1 => (),
                kind => finish_maker(
                    self.book,
                    oid,
                    user,
                    self.exchange,
                    self.events,
                    if kind == 2 { 5 } else { 1 },
                ),
            }
        }
        for i in 0..sweep.cancels.len {
            let record = sweep.cancels.row(i, 40);
            cancel(
                self.book,
                record.at(8),
                record.q(0),
                self.exchange,
                self.events,
                record.b(32),
            );
        }
    }
}

impl Context {
    #[inline(always)]
    unsafe fn order(&self, row: P, core: P, size: u64, original: u64, oid: u64) {
        row.put(0, 0u64);
        row.put(16, 0u64);
        row.at(32).copy(core, CORE);
        row.put(0xd8, self.priority);
        row.put(0xdc, self.score);
        row.put(0xe0, size);
        row.put(0xe8, original);
        row.put(0xf0, oid);
        row.at(0xf8).copy(self.user, 20);
        row.put(0x10c, 0u8);
        row.put(0x10d, self.tif);
    }

    // The sweep has already committed its removals. A failure here with
    // earlier fills produces a closed taker, not an error that undoes them.
    #[inline(always)]
    unsafe fn rest(&self, sweep: &mut Sweep, oid: u64, original: u64) -> Option<bool> {
        let req = self.request;
        let check = Storage::<32>::new();
        let arg = Storage::<16>::new();
        arg.p().put(0, 1u8);
        arg.p().put(8, req);
        capacity_check(check.p(), self.exchange, arg.p());
        if check.p().q(0) != OK {
            if sweep.fills.len == 0 {
                self.reject_record(check.p());
                return None;
            }
            if self.prior {
                release_prior(self.book, self.user, self.prior_oid());
            }
            if (check.p().q(0) as i64) > 0 {
                free(check.p().p(8), check.p().q(0), 0);
            }
            return Some(false);
        }
        let asset = self.asset();
        if !self.price_ok(asset, self.limit) {
            if sweep.fills.len == 0 {
                self.reject(NONE + 19);
                return None;
            }
            if self.prior {
                release_prior(self.book, self.user, self.prior_oid());
            }
            return Some(false);
        }
        let risk = Storage::<48>::new();
        let r = risk.p();
        r.put(0, sweep.remaining);
        r.put(8, original);
        r.put(16, self.limit);
        r.at(24).copy(self.user, 20);
        r.put(44, self.side);
        r.put(45, self.reduce);
        reserve(check.p(), self.house(), asset, r);
        if check.p().q(0) != OK {
            if self.prior {
                self.pending_releases(sweep, true);
            }
            if sweep.fills.len == 0 {
                self.reject_record(check.p());
                return None;
            }
            if (check.p().q(0) as i64) > 0 {
                free(check.p().p(8), check.p().q(0), 0);
            }
            return Some(false);
        }

        let slot = Storage::<ORDER>::new();
        self.order(slot.p(), req, sweep.remaining, original, oid);
        slot.p().put(0x20, 1u64);
        slot.p().put(0x28, sweep.remaining);
        let kind = req.q(0x48);
        let client = Storage::<16>::new();
        client.p().copy(req.at(0xa2), 16);
        let has_client = req.b(0xa1);
        let time = Storage::<12>::new();
        time.p().copy(self.exchange.at(0x60), 12);
        let idx = link_rest(
            self.book,
            slot.p(),
            time.p(),
            self.events,
            self.exchange.field(0xa58).get(0),
        );
        let prior = Storage::<32>::new();
        record_oid(prior.p(), self.book, oid, idx);
        if has_client == 1 {
            record_client(self.book.at(0x38), self.user, oid, client.p());
        }
        let user = self.user_state(self.user);
        record_slot(user.at(0x40), idx);
        increment_open(self.user, kind, self.exchange);
        if self.reduce != 0 {
            push_reduce(self.user_state(self.user), oid);
            sweep.touch(self.user);
        }
        Some(true)
    }

    #[inline(always)]
    unsafe fn emit_closed(&self, backup: P, admitted: &Admitted, oid: u64, total: u64) {
        let size = subtract(admitted.lots, total, site!(REST_SUB));
        if backup.d(0x48) == 9 {
            return;
        }
        let slot = Storage::<ORDER>::new();
        self.order(slot.p(), backup, size, admitted.original, oid);
        let time = Storage::<12>::new();
        time.p().copy(self.exchange.at(0x60), 12);
        let info = self.meta();
        let event = Storage::<EVENT>::new();
        let e = event.p();
        e.put(0, 3u64);
        e.put(8, NONE);
        describe(e.at(0x10), self.book, slot.p(), info);
        clone_builder(e.at(0xb8), backup.at(0x58));
        e.at(0xf0).copy(time.p(), 12);
        e.at(0xfc).copy(self.user, 20);
        e.put(0x110, 1u8);
        append(self.events, EVENT, grow_events).copy(e, EVENT);
    }

    #[inline(always)]
    unsafe fn slot(&self, idx: u64) -> P {
        if idx >= self.book.q(0x90) {
            return NULL;
        }
        let order = self.book.p(0x88).at(idx as usize * ORDER);
        if order.d(0) == 2 {
            NULL
        } else {
            order
        }
    }

    #[inline(always)]
    unsafe fn lookup(&self, id: u64) -> P {
        let Pair(found, index) = find_oid(self.book, id);
        if found.0.addr() != 1 {
            return NULL;
        }
        let i = index.0.addr() as u64;
        let len = self.book.q(16);
        if i >= len {
            bounds(i, len, site!(BAD_INDEX))
        }
        self.slot(self.book.p(8).q(i as usize * 24 + 16))
    }

    #[inline(always)]
    unsafe fn reconcile(&self, user: P) {
        let asset = self.asset();
        let queue = self.user_state(user);
        let removed = Storage::<24>::new();
        removed.p().put(0, VecHeader::EMPTY);
        let house = self.house();
        let args = Storage::<80>::new();
        args.p().put(0, ranges(queue, 8));
        args.p().put(32, self.book);
        args.p().put(40, self.book.at(0x80));
        args.p().put(48, P(ptr::addr_of!(asset).cast_mut().cast()));
        args.p().put(56, house);
        args.p().put(64, user);
        args.p().put(72, removed.p());
        let filtered = Storage::<24>::new();
        filter_reduce(filtered.p(), args.p());
        let old = queue.get::<VecHeader>(0);
        old.release(8);
        let kept = filtered.p().get::<VecHeader>(0);
        queue.put(0, kept.cap);
        queue.put(8, kept.data);
        queue.put(16, 0u64);
        queue.put(24, kept.len);
        for i in 0..kept.len {
            let order = self.lookup(kept.data.q(i as usize * 8));
            if order != NULL {
                self.observe(asset, user);
            }
        }
        self.observe(self.asset(), user);
        // The spot collector appends removed IDs, then discards the list.
        // There is no post-collection call to cancel on this path.
        removed.p().get::<VecHeader>(0).release(8);
    }

    #[inline(always)]
    unsafe fn inspect_triggers(&self, user: P) {
        let mut cursor = Cursor::new(self.user_state(user).at(32), 0xe0);
        loop {
            let Pair(key, variant) = cursor.next::<0xe0>();
            if key == NULL {
                break;
            }
            let id = key.q(0);
            let core = if variant.d(0) == 2 {
                variant.at(8)
            } else {
                variant
            };
            if core.b(0xa0) != 1 || (self.prior && id == self.prior_oid()) || core.b(16) != 0 {
                continue;
            }
            self.observe(self.asset(), user);
        }
    }

    // Traverse the user set in key order, including internal-node keys.
    // Keep a cursor at the next leaf edge and ascend through parent links.
    #[inline(always)]
    unsafe fn visit<const TRIGGERS: bool>(&self, set: &[u64; 3]) {
        let mut node = P(ptr::with_exposed_provenance_mut(set[0] as usize));
        if node == NULL || set[2] == 0 {
            return;
        }
        for _ in 0..set[1] {
            node = node.p(0xe8);
        }
        let mut edge = 0usize;
        for _ in 0..set[2] {
            let mut up = 0;
            while edge >= node.w(0xe6) as usize {
                let parent = node.p(0);
                if parent == NULL {
                    missing(site!(NO_PARENT))
                }
                edge = node.w(0xe4) as usize;
                node = parent;
                up += 1;
            }
            let user = Storage::<20>::new();
            user.p().copy(node.at(8 + 20 * edge), 20);
            edge += 1;
            if up > 0 {
                node = node.p(0xe8 + 8 * edge);
                for _ in 1..up {
                    node = node.p(0xe8);
                }
                edge = 0;
            }
            if TRIGGERS {
                self.inspect_triggers(user.p());
            } else {
                self.reconcile(user.p());
            }
        }
    }
}

#[inline(always)]
unsafe fn execute(ctx: Context) {
    let input = Guard(ctx.request, drop_core);
    let copy = Storage::<CORE>::new();
    clone_core(copy.p(), ctx.request);
    let backup = Guard(copy.p(), drop_core);
    let Some(admitted) = ctx.admit() else { return };
    let oid = if ctx.prior {
        ctx.prior_oid()
    } else {
        let next = ctx.exchange.q(0x38);
        ctx.exchange.put(0x38, next.saturating_add(1));
        next
    };
    let Some(mut sweep) = ctx.sweep(&admitted, oid) else {
        return;
    };
    ctx.pending_releases(&sweep, false);
    let rested = if sweep.rest != 0 {
        match ctx.rest(&mut sweep, oid, admitted.original) {
            Some(true) => {
                input.moved();
                true
            }
            Some(false) => {
                drop(input);
                false
            }
            None => {
                drop(input);
                return;
            }
        }
    } else {
        if sweep.fills.len == 0 {
            ctx.reject(NONE + 8);
            return;
        }
        false
    };
    // A resting insertion moves the original buffers into the slab.
    // Its spare clone is released only after both scratch queues. A
    // non-resting insert consumes the clone at the closed-order event.
    let deferred_copy = if rested {
        Some(backup)
    } else {
        ctx.emit_closed(copy.p(), &admitted, oid, sweep.filled);
        drop(backup);
        None
    };
    if sweep.track == 1 {
        ctx.visit::<false>(&sweep.affected);
    }
    ctx.visit::<true>(&sweep.flipped);
    ctx.out.put(0, sweep.fills);
    ctx.out.put(0x18, sweep.deferred);
    ctx.out.put(0x38, oid);
    ctx.out.at(0x40).copy(ctx.request.at(0xa1), 17);
    ctx.out.put(0x51, (rested && !ctx.prior) as u8);
    drop_user_set(P(ptr::addr_of_mut!(sweep.flipped).cast()));
    if sweep.track != 0 {
        drop_user_set(P(ptr::addr_of_mut!(sweep.affected).cast()));
    }
    sweep.closed.release(32);
    sweep.cancels.release(40);
    core::mem::forget(sweep);
    drop(deferred_copy);
}

// Safety: caller provides live #115 release-layout objects, disjoint writable
// output, and a well-formed owned 0xe0-byte request with valid enum tags.
// The exchange layout is chosen at compile time with --cfg wide.
#[no_mangle]
unsafe extern "C-unwind" fn spot_insert(
    out: P,
    book: P,
    request: P,
    priority: u32,
    score: u32,
    exchange: P,
    events: P,
) {
    let tif = request.b(0xdc);
    execute(Context {
        out,
        book,
        request,
        exchange,
        events,
        priority,
        score,
        user: request.at(0xc8),
        side: request.b(0xb2),
        limit: request.q(0x90),
        reduce: request.b(0xa0),
        tif,
        immediate: matches!(tif, 1 | 3 | 4),
        prior: request.q(0xb8) != 0,
    })
}
