//! Orderbook types whose dyn serde::de::Expected and dyn Debug vtables node #115 keeps.
use core::fmt;
use serde_core::de::{Expected, Visitor};

/// Global allocator shim with the call shape of a jemalloc GlobalAlloc: requests whose
/// alignment is at most 16 and at most the size go to malloc, others to mallocx with the
/// alignment flag; deallocation is sized (sdallocx). The symbols stay unresolved (the bin is linked with
/// --unresolved-symbols=ignore-all and never run). Copied from RE-006-node115-orderbook-fde-rebuild/lib_jem.rs.
pub mod jemalloc_shim {
    use core::alloc::{GlobalAlloc, Layout};

    // The symbols carry the tikv-jemalloc-sys prefix. LLVM models a plain malloc declaration as
    // the C allocator, which cannot touch caller memory, and then sinks field copies across it;
    // the prefixed symbols are opaque, so copies are made before the call as in node 115
    // (observed in 0x22eea60, which reads the order user bytes before its first malloc).
    unsafe extern "C" {
        #[link_name = "_rjem_malloc"]
        fn malloc(size: usize) -> *mut u8;
        #[link_name = "_rjem_mallocx"]
        fn mallocx(size: usize, flags: i32) -> *mut u8;
        #[link_name = "_rjem_sdallocx"]
        fn sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }

    const MIN_ALIGN: usize = 16;

    #[inline]
    fn flags(align: usize, size: usize) -> i32 {
        if align <= MIN_ALIGN && align <= size { 0 } else { align.trailing_zeros() as i32 }
    }

    pub struct Jemalloc;

    // SAFETY: forwards to the C allocator ABI; the build only inspects code, nothing runs.
    unsafe impl GlobalAlloc for Jemalloc {
        #[inline]
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            match flags(l.align(), l.size()) {
                0 => unsafe { malloc(l.size()) },
                f => unsafe { mallocx(l.size(), f) },
            }
        }

        #[inline]
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            unsafe { sdallocx(p, l.size(), flags(l.align(), l.size())) }
        }
    }

    #[global_allocator]
    static ALLOC: Jemalloc = Jemalloc;
}


macro_rules! visitor {
    ($t:ident, $s:literal, $f:ident) => {
        pub struct $t;
        impl<'de> Visitor<'de> for $t {
            type Value = ();
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str($s)
            }
        }
        #[inline(never)]
        pub fn $f() -> &'static dyn Expected {
            &$t
        }
    };
}
visitor!(TwapTriggerVisitor, "struct TwapTrigger", expected_0);
visitor!(TwapScheduleVisitor, "struct TwapSchedule", expected_1);
visitor!(BookOrderVisitor, "struct BookOrder", expected_2);
visitor!(TrailingStopOrderVisitor, "struct TrailingStopOrder", expected_3);
visitor!(LevelSummaryVisitor, "struct LevelSummary", expected_4);
visitor!(WaitingTwapVisitor, "struct WaitingTwap", expected_5);
visitor!(TriggerOrderVisitor, "struct TriggerOrder", expected_6);
visitor!(TwapWireSerdeVisitor, "struct TwapWireSerde", expected_7);
visitor!(OrderWireSerdeVisitor, "struct OrderWireSerde", expected_8);
visitor!(ModifyWireVisitor, "struct ModifyWire", expected_9);
visitor!(LevelVisitor, "struct Level", expected_10);
visitor!(OpenOrderTrackerVisitor, "struct OpenOrderTracker", expected_11);
visitor!(SlabVisitor, "struct Slab", expected_12);
visitor!(CloidTrackerVisitor, "struct CloidTracker", expected_13);
visitor!(HalfVisitor, "struct Half", expected_14);
visitor!(TriggerVisitor, "struct Trigger", expected_15);
visitor!(OrderBuilderInfoVisitor, "struct OrderBuilderInfo", expected_16);
visitor!(TwapTrackerVisitor, "struct TwapTracker", expected_17);
visitor!(CancelVisitor, "struct Cancel", expected_18);
visitor!(TriggerWireSerdeVisitor, "struct TriggerWireSerde", expected_19);
visitor!(TwapTriggerWireVisitor, "struct TwapTriggerWire", expected_20);
visitor!(TwapDetailsWireVisitor, "struct TwapDetailsWire", expected_21);
visitor!(CancelByCloidVisitor, "struct CancelByCloid", expected_22);
visitor!(UserDataVisitor, "struct UserData", expected_23);
visitor!(PerpDataVisitor, "struct PerpData", expected_24);
visitor!(SideMapVisitor, "tuple struct SideMap", expected_25);
visitor!(SpotVisitor, "tuple struct Spot", expected_26);
visitor!(TwapStateVisitor, "struct TwapState", expected_27);
visitor!(OrderCoreVisitor, "struct OrderCore", expected_28);

#[derive(Debug)]
pub enum Side {
    Bid,
    Ask,
}

#[inline(never)]
pub fn debug_side() -> &'static dyn fmt::Debug {
    &Side::Ask
}


#[derive(Debug)]
pub enum Tpsl {
    Tp,
    Sl,
}

#[derive(Debug)]
pub struct Px(pub core::num::NonZeroU64);

#[derive(Debug)]
pub struct Sz(pub u64);

#[derive(Debug)]
pub struct Oid(pub u64);

#[derive(Debug)]
pub struct TwapId(pub u64);

#[derive(Debug)]
pub struct Trigger {
    pub is_market: bool,
    pub trigger_px: Px,
    pub tpsl: Tpsl,
}

#[derive(Debug)]
pub struct LevelSummary {
    pub sz: Sz,
    pub n_orders: usize,
}

#[derive(Debug)]
pub struct PriorityKey {
    pub priority_rate: u32,
    pub oid: Oid,
}

#[derive(Debug)]
pub enum OrderDescription {
    Limit,
    Market,
    TakeProfitMarket,
    TakeProfitLimit,
    StopMarket,
    StopLimit,
    CloseForVaultWithdrawal,
    SpotDustConversion,
    BoleLiquidation,
    TwapSlice(TwapId),
    TrailingStopMarket,
}

#[inline(never)]
pub fn debug_refs(k: usize) -> &'static dyn fmt::Debug {
    match k {
        0 => &&Oid(7),
        1 => &&LevelSummary { sz: Sz(1), n_orders: 2 },
        2 => &&PriorityKey { priority_rate: 3, oid: Oid(4) },
        3 => &&Trigger { is_market: true, trigger_px: Px(core::num::NonZeroU64::MIN), tpsl: Tpsl::Sl },
        _ => &OrderDescription::TwapSlice(TwapId(5)),
    }
}

#[derive(Debug)]
pub struct Time(pub u64);

#[derive(Debug)]
pub struct User(pub [u8; 20]);

#[derive(Debug)]
pub struct SubBuilder {
    pub builder: User,
    pub share: u64,
}

#[derive(Debug)]
pub struct OrderBuilderInfo {
    pub builder: User,
    pub fee_rate: u64,
    pub sub_builders: Vec<SubBuilder>,
}

#[derive(Debug)]
pub struct Relationships {
    pub children: Vec<Oid>,
    pub parent: Option<Oid>,
    pub sibling: Option<Oid>,
}

#[derive(Debug)]
pub struct OrderCore {
    pub timestamp: Time,
    pub sz: Option<Sz>,
    pub reduce_only: bool,
    pub relationships: Relationships,
    pub description: OrderDescription,
    pub cloid: Option<Cloid>,
    pub builder: Option<OrderBuilderInfo>,
    pub side: Side,
    pub limit_px: Px,
}

pub use hash128::H128;

/// #115 Option<Cloid> Debug vtables are size 17, align 1 (0x642db20, 0x642ffb0, 0x64337c8, 0x6452c68).
#[derive(Debug)]
pub struct Cloid(pub H128);

/// dyn Debug of owned values with drop glue: the vtable carries drop_in_place::<T> (the derived Debug of a
/// containing struct coerces each non-last field to &dyn Debug this way).
#[inline(never)]
pub fn debug_owned(k: usize, core: &OrderCore) -> &dyn fmt::Debug {
    match k {
        0 => core,
        _ => &core.relationships,
    }
}

/// Layout stand-in for the 12-byte, align-4 `time` field of `PriorityDequeEntry` (#115 reads it through the
/// vtable 0x642fed0, slot 0x243c1b0 `base::Time::fmt`, a hand-written Debug not rebuilt here).
#[derive(Debug)]
pub struct EntryTime(pub [u32; 3]);

/// #115 `<&PriorityDequeEntry as Debug>::fmt` (0x241e8d0) writes `time` (offset 0x10) then `key` (offset 0).
#[derive(Debug)]
pub struct PriorityDequeEntry {
    pub time: EntryTime,
    pub key: PriorityKey,
}

/// Owners of the deques are not identified; only the element type reaches the vtables
/// (`[drop_in_place::<VecDeque<T>>, 32, 8, <VecDeque<T> as Debug>::fmt]`, 0x642fd78, 0x642fdf8, 0x64a38b8).
pub struct Deques {
    pub oids: std::collections::VecDeque<Oid>,
    pub entries: std::collections::VecDeque<PriorityDequeEntry>,
}

#[inline(never)]
pub fn debug_deques(k: usize, d: &Deques) -> &dyn fmt::Debug {
    match k {
        0 => &d.oids,
        _ => &d.entries,
    }
}

/// Payload of the #115 Option<BookOrderKey> Debug vtables (size 16, align 8: 0x642d9a0, 0x642fd38, 0x6433628):
/// the slot calls <&BookOrderKey as Debug>::fmt (0x241ec10), which writes the tuple name and one &u64 field.
#[derive(Debug)]
pub struct BookOrderKey(pub u64);

/// Payload of the #115 Option<PriorityRate> Debug vtables (size 8, align 4: 0x642d9e0, 0x6433688, ...):
/// the slot calls <&PriorityRate as Debug>::fmt (0x241ea90).
#[derive(Debug)]
pub struct PriorityRate(pub u32);

/// Payload of the node Option<Tif> Debug vtables (size 1, align 1; None niche 5): order time in force.
#[derive(Debug, Clone, Copy)]
pub enum Tif { Alo, Ioc, Gtc, FrontendMarket, LiquidationMarket }

pub struct Tifs { pub tif: Option<Tif> }

#[inline(never)]
pub fn debug_tifs(d: &Tifs) -> &dyn fmt::Debug { &d.tif }

pub struct Keys {
    pub key: Option<BookOrderKey>,
    pub rate: Option<PriorityRate>,
}

#[inline(never)]
pub fn debug_keys(k: usize, d: &Keys) -> &dyn fmt::Debug {
    match k {
        0 => &d.key,
        _ => &d.rate,
    }
}

/// Market quantities of the assets lane, copied from RE-001-node115-market-quantity-debug/qty.rs (MIT): the slots
/// of the #115 Px/Sz Debug vtables are its direct (196 B) and reference (199 B) bodies, registered under assets.
pub mod mkt {
    use std::fmt::{self, Debug, Formatter};
    pub trait Market {
        const NAME: &'static str;
    }
    pub struct Spot;
    pub struct Perp;
    impl Market for Spot {
        const NAME: &'static str = "Spot";
    }
    impl Market for Perp {
        const NAME: &'static str = "Perp";
    }
    struct Word(std::num::NonZeroU64);
    impl fmt::Display for Word {
        fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
            fmt::Display::fmt(&self.0, f)
        }
    }
    pub struct Px<M>(pub std::num::NonZeroU64, pub std::marker::PhantomData<M>);
    impl<M: Market> Debug for Px<M> {
        #[inline(always)]
        fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
            let name = "Px";
            write!(f, "{}({}", name, Word(self.0))?;
            write!(f, ", {}", M::NAME)?;
            f.write_str(")")
        }
    }
    pub struct Sz<M>(pub u64, pub std::marker::PhantomData<M>);
    impl<M: Market> Debug for Sz<M> {
        #[inline(always)]
        fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
            let name = "Sz";
            write!(f, "{}({}", name, self.0.to_owned())?;
            write!(f, ", {}", M::NAME)?;
            f.write_str(")")
        }
    }
    pub struct Qtys {
        pub perp_px: Px<Perp>,
        pub spot_px: Px<Spot>,
        pub perp_sz: Sz<Perp>,
        pub spot_sz: Sz<Spot>,
    }
    #[inline(never)]
    pub fn debug_qtys(k: usize, d: &Qtys) -> &dyn Debug {
        match k {
            0 => &d.perp_px,
            1 => &d.spot_px,
            2 => &d.perp_sz,
            _ => &d.spot_sz,
        }
    }
    pub struct PxRefs<'a> {
        pub perp: &'a Px<Perp>,
        pub spot: &'a Px<Spot>,
    }
    #[inline(never)]
    pub fn debug_px_refs<'a>(k: usize, r: &'a PxRefs<'a>) -> &'a dyn Debug {
        match k {
            0 => &r.perp,
            _ => &r.spot,
        }
    }
}

fn main() {
    let all: [fn() -> &'static dyn Expected; 29] = [expected_0, expected_1, expected_2, expected_3, expected_4, expected_5, expected_6, expected_7, expected_8, expected_9, expected_10, expected_11, expected_12, expected_13, expected_14, expected_15, expected_16, expected_17, expected_18, expected_19, expected_20, expected_21, expected_22, expected_23, expected_24, expected_25, expected_26, expected_27, expected_28];
    for f in all {
        let e = std::hint::black_box(f)();
        println!("{}", format_args!("{}", Wrap(e)));
    }
    println!("{:?}", std::hint::black_box(debug_side)());
    for k in 0..5 {
        println!("{:?}", std::hint::black_box(debug_refs)(std::hint::black_box(k)));
    }
    let core = OrderCore {
        timestamp: Time(1),
        sz: std::hint::black_box(Some(Sz(2))),
        reduce_only: false,
        relationships: Relationships { children: std::hint::black_box(vec![Oid(3)]), parent: None, sibling: Some(Oid(4)) },
        description: OrderDescription::Limit,
        cloid: std::hint::black_box(Some(Cloid(H128([9; 16])))),
        builder: std::hint::black_box(Some(OrderBuilderInfo { builder: User([5; 20]), fee_rate: 6, sub_builders: Vec::new() })),
        side: Side::Bid,
        limit_px: Px(core::num::NonZeroU64::MIN),
    };
    for k in 0..2 {
        println!("{:?}", std::hint::black_box(debug_owned)(std::hint::black_box(k), &core));
    }
    let deques = Deques {
        oids: std::hint::black_box(std::collections::VecDeque::from([Oid(8)])),
        entries: std::hint::black_box(std::collections::VecDeque::from([PriorityDequeEntry {
            time: EntryTime([1, 2, 3]),
            key: PriorityKey { priority_rate: 4, oid: Oid(5) },
        }])),
    };
    for k in 0..2 {
        println!("{:?}", std::hint::black_box(debug_deques)(std::hint::black_box(k), &deques));
    }
    let keys = Keys { key: std::hint::black_box(Some(BookOrderKey(7))), rate: std::hint::black_box(Some(PriorityRate(3))) };
    for k in 0..2 {
        println!("{:?}", std::hint::black_box(debug_keys)(std::hint::black_box(k), &keys));
    }
    let tifs = Tifs { tif: std::hint::black_box(Some(Tif::Gtc)) };
    println!("{:?}", std::hint::black_box(debug_tifs)(&tifs));
    let one = core::num::NonZeroU64::MIN;
    let qtys = mkt::Qtys {
        perp_px: mkt::Px(std::hint::black_box(one), std::marker::PhantomData),
        spot_px: mkt::Px(std::hint::black_box(one), std::marker::PhantomData),
        perp_sz: mkt::Sz(std::hint::black_box(5), std::marker::PhantomData),
        spot_sz: mkt::Sz(std::hint::black_box(6), std::marker::PhantomData),
    };
    for k in 0..4 {
        println!("{:?}", std::hint::black_box(mkt::debug_qtys)(std::hint::black_box(k), &qtys));
    }
    let refs = mkt::PxRefs { perp: &qtys.perp_px, spot: &qtys.spot_px };
    for k in 0..2 {
        println!("{:?}", std::hint::black_box(mkt::debug_px_refs)(std::hint::black_box(k), &refs));
    }
}

struct Wrap(&'static dyn Expected);

impl fmt::Display for Wrap {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.0.fmt(f)
    }
}
