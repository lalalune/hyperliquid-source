//! RE-006, Linux x86-64 #115. Standalone reconstruction of the two perpetual
//! insertions. Link the helper declarations against the verified call map in
//! compare.py. Only the offline interpreter supplies the surrounding exchange.
#![no_std]

use core::{cell::UnsafeCell, mem::MaybeUninit, ptr};

const NONE: u64 = 1 << 63;
const OK: u64 = NONE + 27;
const DEX: u64 = 10_000;
const LEVEL: usize = 0x88;
const ORDER: usize = 0x110;
const FILL: usize = 0x278;
const EVENT: usize = 0x2b8;
const CORE: usize = 0xb8;

// Untyped storage at the machine ABI. A discontinued union arm, padding, or a
// withdrawn pointer may be uninitialized. Only read the fields of a live arm.
#[repr(transparent)]
#[derive(Copy, Clone, PartialEq, Eq)]
struct P(*mut u8);
const NULL: P = P(ptr::null_mut());
const EMPTY: P = P(ptr::without_provenance_mut(8));

#[repr(C, align(16))]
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
    fn drop_reason(reason: P);
    fn drop_core(core: P);
    fn drop_sweep(sweep: P);
    fn drop_step(step: P);
    fn clone_builder_rows(out: P, source: P);
    fn grow_removals(vec: P);
    fn grow_cancels(vec: P);
    fn grow_fills(vec: P);
    fn grow_ids(vec: P);
    fn grow_deferred(vec: P);
    fn grow_events(vec: P);
    fn account_check(out: P, house: P, user: P, asset: u64, reduce: u8, mode: u8);
    fn top_prices(out: P, halves: P);
    fn display_prices(out: P, prices: P, book: P, house: P);
    fn level_tree_next(iter: P) -> Pair;
    fn trigger_tree_next(iter: P) -> Pair;
    fn position(house: P, user: P, asset: u64) -> i64;
    fn tick_size(house: P, asset: u64, price: u64) -> core::num::NonZeroU64;
    fn close_exemption(house: P, user: P, asset: u64, size: u64, side: u8) -> u8;
    fn order_check(out: P, house: P, row: P);
    fn level_iter(out: P, half: P);
    fn level_next(iter: P) -> Pair;
    fn select_market(asset: u64, houses: P, other: P) -> P;
    fn price_allowed(market: P, policy: u8, asset: u64, side: u8, price: u64, time: P) -> u8;
    fn step(out: P, asset: u64, maker: P, exchange: P, taker: P, lots: u64);
    fn user_lookup(users: P, user: P) -> P;
    fn select_dex(houses: P, dex: u64) -> P;
    fn retry_account(exchange: P, user: P, quote: u64, kind: u64, dex: u64, arg: P, mode4: u8);
    fn apply_fill(house: P, policy: u8, fill: P, fees: P);
    fn resize(order: P, asset: u64, size: u64, journal: P, count: P, level: P);
    fn sign_changes(out: P, sides: P, fill: P, crossed: P);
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
    fn asset_info(exchange: P, asset: u64) -> P;
    fn describe(out: P, book: P, row: P, info: P);
    fn filter_reduce(out: P, args: P);
    fn find_oid(book: P, oid: u64) -> Pair;
    fn search_ring(half: P, key: P) -> Pair;
    fn find_level(half: P, key: P) -> P;
    fn drop_user_set(set: P);
    fn log_overflow(kind: u64, site: P);
    fn missing(location: P) -> !;
    fn bounds(index: u64, length: u64, location: P) -> !;
    fn assertion(text: P, length: u64, location: P) -> !;
    fn failed_expect(text: P, length: u64, error: P, vtable: P, location: P) -> !;
    static NO_HEAD: u8;
    static BAD_SLOT: u8;
    static BAD_INDEX: u8;
    static NO_PARENT: u8;
    static BAD_PRICE: u8;
    static PRICE_ERROR: u8;
    static PRICE_FMT: u8;
    static DEX_READ: u8;
    static DEX_WRITE: u8;
    static DEX_ERROR: u8;
    static DEX_FMT: u8;
    static ZERO_SIZE: u8;
    static ZERO_SIZE_TEXT: u8;
    static SIZE_SUB: u8;
    static SIZE_ADD: u8;
    static REST_SUB: u8;
    static QUEUE_ADD: u8;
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
    unsafe fn house(&self, asset: u64, write: bool) -> P {
        let dex = asset / DEX;
        let houses = self.exchange.field(0x7c0);
        let reason = Storage::<0x70>::new();
        reason.p().put(0, 0x156u16);
        if dex >= houses.q(16) {
            failed_expect(
                site!(DEX_ERROR),
                43,
                reason.p(),
                site!(DEX_FMT),
                if write {
                    site!(DEX_WRITE)
                } else {
                    site!(DEX_READ)
                },
            )
        }
        let row = houses.p(8).at(dex as usize * 0x510);
        drop_reason(reason.p());
        row
    }
    #[inline(always)]
    unsafe fn asset(&self) -> u64 {
        self.book.q(0x110)
    }
    #[inline(always)]
    unsafe fn market(&self, asset: u64) -> P {
        select_market(asset, self.exchange.field(0x7c0), self.exchange.at(0x80))
    }
    #[inline(always)]
    unsafe fn price_ok(&self, market: P, asset: u64, px: u64) -> bool {
        let clock = Storage::<12>::new();
        clock.p().copy(self.exchange.at(0x60), 12);
        price_allowed(
            market,
            self.exchange.field(0xb9a).b(0),
            asset,
            self.side,
            px,
            clock.p(),
        ) != 0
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

// Halted assets are unsigned BTreeSet keys. Levels use signed keys in a
// differently laid out BTreeMap; the two searches cannot share offsets.
#[inline(always)]
unsafe fn halted(house: P, asset: u64) -> bool {
    let mut node = house.p(0x4c8);
    let mut height = house.q(0x4d0);
    if node == NULL {
        return false;
    }
    loop {
        let mut index = 0;
        while index < (node.w(0x62) as usize) {
            let key = node.q(8 + index * 8);
            if key == asset {
                return true;
            }
            if key > asset {
                break;
            }
            index += 1;
        }
        if height == 0 {
            return false;
        }
        height -= 1;
        node = node.p(0x68 + 8 * index);
    }
}

#[inline(always)]
fn too_large(px: u64, lots: u64) -> bool {
    match px.checked_mul(lots) {
        None => true,
        Some(v) => v > NONE - 2,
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
        let house = self.house(asset, false);
        if halted(house, asset) {
            self.reject(NONE + 23);
            return None;
        }
        let result = Storage::<32>::new();
        account_check(
            result.p(),
            house,
            self.user,
            asset,
            self.reduce,
            self.exchange.field(0xb99).b(0),
        );
        if result.p().q(0) != OK {
            self.reject_record(result.p());
            return None;
        }
        let top = Cursor::new(self.opposite(), LEVEL).next::<LEVEL>().0;
        let crosses = top != NULL && self.crosses((top.q(0) as i64).unsigned_abs());
        let prices = Storage::<16>::new();
        match self.tif {
            0 => {
                if crosses {
                    top_prices(prices.p(), self.book.at(0xa8));
                    display_prices(self.out.at(16), prices.p(), self.book, house);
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
        let specified = self.request.q(0) != 0;
        let pos = if self.reduce == 0 {
            if !specified {
                assertion(site!(ZERO_SIZE_TEXT), 29, site!(ZERO_SIZE))
            }
            None
        } else {
            let pos = position(house, self.user, asset);
            if pos == 0 || (pos > 0) as u8 != self.side {
                self.reject(NONE + 5);
                return None;
            }
            Some(pos.unsigned_abs())
        };
        let px = self.limit;
        if px > 1_000_000_000_000_000 || px % tick_size(house, asset, px).get() != 0 {
            self.reject(NONE);
            return None;
        }
        let original = if specified {
            self.request.q(8)
        } else {
            pos.unwrap_unchecked()
        };
        let lots = pos.map_or(original, |size| size.min(original));
        top_prices(prices.p(), self.book.at(0xa8));
        if !(self.immediate || self.reduce != 0)
            || close_exemption(house, self.user, asset, lots, self.side) == 0
        {
            let other = prices.p().q((self.side ^ 1) as usize * 8);
            let effective = if other == 0 {
                px
            } else if self.side == 0 {
                px.min(other)
            } else {
                px.max(other)
            };
            let addr = self.user.get::<[u8; 20]>(0);
            if too_large(px, lots)
                || too_large(effective, lots)
                || (effective * lots < 10_000_000 && addr != [0xff; 20] && addr != [0xee; 20])
            {
                self.reject(NONE + 1);
                self.out.put(16, 10.0_f64);
                return None;
            }
        }
        let risk = Storage::<56>::new();
        let r = risk.p();
        r.put(0, asset);
        r.put(8, lots);
        r.put(16, px);
        r.at(24).copy(self.user, 20);
        r.put(44, self.side);
        r.put(45, self.immediate as u8);
        r.put(46, crosses as u8);
        r.put(47, self.exchange.field(0xb98).b(0));
        r.put(48, self.reduce);
        order_check(result.p(), house, r);
        if result.p().q(0) != OK {
            self.reject_record(result.p());
            return None;
        }
        Some(Admitted { lots, original })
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

// Original request storage stays with the caller until it is moved to
// the book or into the attempted-rest temporary. In the early rejection
// path the function releases the two vectors directly, clone first.
#[inline(always)]
unsafe fn release_core(p: P) {
    p.get::<VecHeader>(0x30).release(8);
    if (p.q(0x58) as i64) > 0 {
        p.get::<VecHeader>(0x58).release(32);
    }
}

impl Guard {
    #[inline(always)]
    unsafe fn release_request(self) {
        let p = self.0;
        self.moved();
        release_core(p);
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
// The accumulator is moved intact into the commit stage. The second user
// set is filled only by sign_changes.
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
            track: 1,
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

// A status of zero may cause one more quote after preparing the maker's
// account. This precedes both the optional fill and maker disposition.
impl Context {
    #[inline(always)]
    unsafe fn quote(&self, result: P, asset: u64, maker: P, taker: P, lots: u64) {
        step(result, asset, maker, self.exchange, taker, lots);
        if result.b(0x2a0) != 0 {
            return;
        }
        let user = maker.at(0xf8);
        let account = user_lookup(self.exchange.field(0x968), user);
        if account == NULL {
            return;
        }
        let mode = account.b(0x3c);
        if (mode == 4 && self.exchange.b(0x7b8) == 0) || (mode == 3 && self.exchange.b(0x7b9) == 0)
        {
            let old = Guard(result, drop_step);
            let dex = asset / DEX;
            let house = select_dex(self.exchange.field(0x7c0), dex);
            let option = Storage::<64>::new();
            option.p().put(0, 2u64);
            retry_account(
                self.exchange,
                user,
                house.q(0x58),
                1,
                dex,
                option.p(),
                (mode == 4) as u8,
            );
            let retry = Storage::<0x2a8>::new();
            step(retry.p(), asset, maker, self.exchange, taker, lots);
            drop(old);
            result.copy(retry.p(), 0x2a8);
        }
    }
    #[inline(always)]
    unsafe fn fill(&self, sweep: &mut Sweep, maker: P, level: P, record: P) {
        let house = self.house(record.q(0x248), true);
        apply_fill(
            house,
            self.exchange.field(0xb9a).b(0),
            record,
            self.exchange.field(0x7d8),
        );
        let qty = record.q(0x250);
        resize(
            maker,
            record.q(0x248),
            subtract(maker.q(0xe0), qty, site!(SIZE_SUB)),
            self.events,
            self.book.at(0x118),
            level,
        );
        sweep.remaining = subtract(sweep.remaining, qty, site!(SIZE_SUB));
        sweep.filled = add(sweep.filled, qty, site!(SIZE_ADD));
        let users = Storage::<40>::new();
        sign_changes(
            users.p(),
            record,
            record,
            P(ptr::addr_of_mut!(sweep.flipped).cast()),
        );
        sweep.touch(users.p());
        sweep.touch(users.p().at(20));
        if maker.q(0xe0) == 0 {
            sweep.close(maker.q(0xf0), maker.at(0xf8), 0);
        }
        self.book.put(0x108, record.q(0x240));
        append(P(ptr::addr_of_mut!(sweep.fills).cast()), FILL, grow_fills).copy(record, FILL);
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
            if !self.price_ok(self.market(asset), asset, px) {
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
                let row = Storage::<0x2a8>::new();
                self.quote(row.p(), asset, maker, taker, result.remaining);
                result.remaining = row.p().q(0x298);
                if row.p().q(0) != 2 {
                    self.fill(&mut result, maker, level, row.p());
                }
                let status = row.p().b(0x2a0);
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
                let error = row.p().at(0x278);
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
        row.put(0x10c, self.request.b(0) ^ 1);
        row.put(0x10d, self.tif);
    }

    // The sweep has already committed its removals. A failure here with
    // earlier fills produces a closed taker and retains those executions.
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
        let market = self.market(asset);
        if !self.price_ok(market, asset, self.limit) {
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
        reserve(check.p(), market, asset, r);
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
        let info = asset_info(self.exchange, self.asset());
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
    unsafe fn locate_level(&self, order: P, trim: bool) -> P {
        let price = order.q(0xb0) as i64;
        if price < 0 {
            let error = Storage::<1>::new();
            failed_expect(
                site!(PRICE_ERROR),
                43,
                error.p(),
                site!(PRICE_FMT),
                site!(BAD_PRICE),
            );
        }
        let side = order.b(0xd2);
        let key = if side == 0 { -price } else { price };
        let half = self.book.at(0xa8 + side as usize * 32);
        let arg = P(ptr::addr_of!(key).cast_mut().cast());
        if trim {
            return find_level(half, arg);
        }
        let cap = half.q(0);
        if cap != NONE {
            let Pair(flag, pos) = search_ring(half, arg);
            let index = pos.0.addr() as u64;
            if flag.0.addr() & 1 != 0 || index >= half.q(24) {
                return NULL;
            }
            let mut physical = half.q(16) + index;
            if physical >= cap {
                physical -= cap;
            }
            return half.p(8).at(physical as usize * LEVEL + 8);
        }
        let mut node = half.p(8);
        let mut h = half.q(16);
        if node == NULL {
            return NULL;
        }
        loop {
            let mut i = 0;
            while i < node.w(0x5e2) as usize {
                let k = node.q(0x588 + i * 8) as i64;
                if k == key {
                    return node.at(i * 0x80);
                }
                if k > key {
                    break;
                }
                i += 1;
            }
            if h == 0 {
                return NULL;
            }
            node = node.p(0x5e8 + i * 8);
            h -= 1;
        }
    }

    #[inline(always)]
    unsafe fn drain_cancels(&self, user: P, ids: VecHeader) {
        let _owner = BufferOwner(ids, 8);
        for i in 0..ids.len {
            let id = ids.data.q(i as usize * 8);
            cancel(self.book, user, id, self.exchange, self.events, 10);
        }
    }

    #[inline(always)]
    unsafe fn reconcile(&self, user: P) {
        let asset = self.asset();
        let queue = self.user_state(user);
        let removed = Storage::<24>::new();
        removed.p().put(0, VecHeader::EMPTY);
        let house = self.house(self.asset(), false);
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
        let mut total = 0;
        for i in 0..kept.len {
            let order = self.lookup(kept.data.q(i as usize * 8));
            if order == NULL {
                continue;
            }
            let side = order.b(0xd2);
            let pos = position(house, user, asset);
            if pos == 0 || (pos > 0) as u8 != side {
                continue;
            }
            let mut size = pos.unsigned_abs().min(order.q(0xe0));
            if order.q(0x20) != 0 {
                size = size.min(order.q(0x28));
            }
            let level = self.locate_level(order, false);
            resize(order, asset, size, self.events, self.book.at(0x118), level);
            total = add(total, order.q(0xe0), site!(QUEUE_ADD));
        }
        let allowable = position(house, user, self.asset()).unsigned_abs();
        while queue.q(24) != 0 && total > allowable {
            let mut head = queue.q(16);
            let cap = queue.q(0);
            if head >= cap {
                head -= cap;
            }
            let id = queue.p(8).q(head as usize * 8);
            let order = self.lookup(id);
            let excess = total - allowable;
            if order != NULL && order.q(0xe0) > excess {
                let level = self.locate_level(order, true);
                resize(
                    order,
                    asset,
                    order.q(0xe0) - excess,
                    self.events,
                    self.book.at(0x118),
                    level,
                );
                break;
            }
            head += 1;
            if head >= cap {
                head -= cap;
            }
            queue.put(16, head);
            queue.put(24, queue.q(24) - 1);
            if order != NULL {
                total -= order.q(0xe0);
                append(removed.p(), 8, grow_ids).put(0, id);
            }
        }
        self.drain_cancels(user, removed.p().get(0));
    }

    #[inline(always)]
    unsafe fn cull_triggers(&self, user: P) {
        let removed = Storage::<24>::new();
        removed.p().put(0, VecHeader::EMPTY);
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
            let side = core.b(0xb2);
            let house = self.house(self.asset(), false);
            let pos = position(house, user, self.asset());
            if pos == 0 || (pos < 0) as u8 == side {
                append(removed.p(), 8, grow_ids).put(0, id);
            }
        }
        self.drain_cancels(user, removed.p().get(0));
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
                self.cull_triggers(user.p());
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
    let Some(admitted) = ctx.admit() else {
        backup.moved();
        release_core(copy.p());
        input.release_request();
        return;
    };
    let oid = if ctx.prior {
        ctx.prior_oid()
    } else {
        let next = ctx.exchange.q(0x38);
        ctx.exchange.put(0x38, next.saturating_add(1));
        next
    };
    let Some(mut sweep) = ctx.sweep(&admitted, oid) else {
        backup.moved();
        release_core(copy.p());
        input.release_request();
        return;
    };
    ctx.pending_releases(&sweep, false);
    let (rested, deferred_input) = if sweep.rest != 0 {
        match ctx.rest(&mut sweep, oid, admitted.original) {
            Some(true) => {
                input.moved();
                (true, None)
            }
            Some(false) => {
                drop(input);
                (false, None)
            }
            None => {
                drop(input);
                return;
            }
        }
    } else {
        if sweep.fills.len == 0 {
            ctx.reject(NONE + 8);
            drop(sweep);
            drop(backup);
            input.release_request();
            return;
        }
        (false, Some(input))
    };
    let retained = if rested {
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
    drop(retained);
    if let Some(request) = deferred_input {
        request.release_request();
    }
}

// Safety: caller provides live #115 release-layout objects, disjoint writable
// output, and a well-formed owned 0xe0-byte request with valid enum tags.
// The exchange layout is chosen at compile time with --cfg wide.
#[no_mangle]
unsafe extern "C-unwind" fn perpetual_insert(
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
