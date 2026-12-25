//! The exchange state without and with the 0xb70-byte setup, and the step from one to the other. MIT.
//!
//! Fields are named after their offset in the state without the setup. The declaration order is the order in which
//! #115 copies the fields. The compiler chooses the offsets, and the assertions compare them with #115.
use std::mem::offset_of;

/// Tags with different numbers of unused values. The compiler puts fields with more unused values first, which stands in
/// for the types that give the fields their place in #115.
macro_rules! tags {
    ($($name:ident $last:literal)*) => { $(
        #[derive(Clone, Copy)]
        #[repr(u64)]
        pub enum $name { A = 0, Z = $last }
    )* };
}
tags! {
    K1 1 K2 2 K3 3 K4 4 K5 5 K6 6 K7 7 K8 8 K9 9 K10 10
    K11 11 K12 12 K13 13 K14 14 K15 15 K16 16 K17 17 K18 18 K19 19 K20 20
    K21 21 K22 22 K23 23 K24 24 K25 25 K26 26 K27 27 K28 28 K29 29 K30 30
    K31 31 K32 32 K33 33 K34 34 K35 35 K36 36 K37 37 K38 38
}

/// `N + 1` words with drop code that may unwind.
#[repr(C)]
pub struct Part<T, const N: usize>(Owned<T>, [u64; N]);
pub struct Owned<T>(T);
impl<T> Drop for Owned<T> {
    #[inline(never)]
    fn drop(&mut self) {
        std::hint::black_box(&self.0);
        if std::hint::black_box(false) {
            panic!()
        }
    }
}
pub type Setup = Part<K4, 365>;

/// `field: type, offset without the setup, offset with it;`
macro_rules! layout {
    ($($name:ident { $($field:ident: $ty:ty, $($at:literal)+;)* })*) => { $(
        pub struct $name<T> { $($field: $ty),* }
        const _: () = { $(check!($name $field $($at)+);)* };
    )* };
}
macro_rules! check {
    ($name:ident $field:ident $with:literal) => { assert!(offset_of!($name<Setup>, $field) == $with) };
    ($name:ident $field:ident $without:literal $with:literal) => {
        assert!(offset_of!($name<()>, $field) == $without && offset_of!($name<Setup>, $field) == $with)
    };
}
layout! {
    Locus {
        f7c0: Part<K5, 2>, 0x7c0 0x1330;
        f80: Part<K2, 189>, 0x80 0x80;
        f7d8: Part<K6, 49>, 0x7d8 0x1348;
        f968: Part<K7, 8>, 0x968 0x14d8;
        f9f8: Part<K9, 3>, 0x9f8 0x1568;
        f670: Part<K3, 41>, 0x670 0x670;
        fb78: Part<K13, 2>, 0xb78 0x16e8;
        fa78: Part<K12, 31>, 0xa78 0x15e8;
        f9b0: Part<K8, 8>, 0x9b0 0x1520;
        fa18: Part<K10, 3>, 0xa18 0x1588;
        fa38: Part<K11, 7>, 0xa38 0x15a8;
        f0: Part<K1, 15>, 0x0 0x0;
        setup: T, 0x7c0;
        number: u64, 0xb90 0x1700;
        pair: u16, 0xb98 0x1708;
        last: u8, 0xb9a 0x170a;
    }
    State {
        fd88: Part<K3, 107>, 0xd88 0x18f8;
        f1108: Part<K5, 1242>, 0x1108 0x1c78;
        f37f0: Part<K7, 7>, 0x37f0 0x4360;
        f3830: Part<K8, 4>, 0x3830 0x43a0;
        f3858: Part<K9, 21>, 0x3858 0x43c8;
        f3908: Part<K10, 30>, 0x3908 0x4478;
        f3a00: Part<K11, 7>, 0x3a00 0x4570;
        f3a40: Part<K12, 7>, 0x3a40 0x45b0;
        f3a80: Part<K13, 7>, 0x3a80 0x45f0;
        f3ac0: Part<K14, 2>, 0x3ac0 0x4630;
        f3ad8: Part<K15, 2>, 0x3ad8 0x4648;
        f3af0: Part<K16, 44>, 0x3af0 0x4660;
        f3c58: Part<K17, 17>, 0x3c58 0x47c8;
        f3ce8: Part<K18, 10>, 0x3ce8 0x4858;
        f3d40: Part<K19, 6>, 0x3d40 0x48b0;
        f3d78: Part<K20, 3>, 0x3d78 0x48e8;
        f3d98: Part<K21, 22>, 0x3d98 0x4908;
        f3e50: Part<K22, 22>, 0x3e50 0x49c0;
        f3f08: Part<K23, 15>, 0x3f08 0x4a78;
        f3f88: Part<K24, 3>, 0x3f88 0x4af8;
        f3fa8: Part<K25, 3>, 0x3fa8 0x4b18;
        f3fc8: Part<K26, 5>, 0x3fc8 0x4b38;
        f3ff8: Part<K27, 3>, 0x3ff8 0x4b68;
        f4018: Part<K28, 3>, 0x4018 0x4b88;
        f4038: Part<K29, 3>, 0x4038 0x4ba8;
        f4058: Part<K30, 8>, 0x4058 0x4bc8;
        f40a0: Part<K31, 3>, 0x40a0 0x4c10;
        f40c0: Part<K32, 14>, 0x40c0 0x4c30;
        f4138: Part<K33, 3>, 0x4138 0x4ca8;
        f41a8: Part<K35, 5>, 0x41a8 0x4d18;
        f41e8: Part<K37, 2>, 0x41e8 0x4d58;
        f4200: Part<K38, 3>, 0x4200 0x4d70;
        f4288: [u32; 3], 0x4288 0x4df8;
        f4294: [u32; 3], 0x4294 0x4e04;
        f42a0: [u32; 3], 0x42a0 0x4e10;
        f42b0: [u8; 21], 0x42b0 0x4e20;
        fba0: Part<K2, 60>, 0xba0 0x1710;
        locus: Locus<T>, 0x0 0x0;
        f4158: (K34, u64), 0x4158 0x4cc8;
        f4168: (K34, u64), 0x4168 0x4cd8;
        f4220: f64, 0x4220 0x4d90;
        f10e8: (K4, u64), 0x10e8 0x1c58;
        f4178: (K34, u64), 0x4178 0x4ce8;
        f4188: (K34, u64), 0x4188 0x4cf8;
        f4228: (u64, u64), 0x4228 0x4d98;
        f4238: f64, 0x4238 0x4da8;
        f10f8: (K4, u64), 0x10f8 0x1c68;
        f4240: (u64, u64), 0x4240 0x4db0;
        f4250: Part<u64, 2>, 0x4250 0x4dc0;
        f4198: (K34, u64), 0x4198 0x4d08;
        f37e0: (K6, f64), 0x37e0 0x4350;
        f41d8: (K36, u64), 0x41d8 0x4d48;
        f42ac: (u16, u16), 0x42ac 0x4e1c;
        f4268: (u64, u64), 0x4268 0x4dd8;
        f4278: (u64, u64), 0x4278 0x4de8;
    }
}
const _: () = assert!(size_of::<State<()>>() == 0x42c8 && size_of::<State<Setup>>() == 0x4e38 && size_of::<Setup>() == 0xb70);

impl Locus<()> {
    /// `cold` keeps this step out of rustc's own inliner. LLVM inlines it.
    #[cold]
    fn join(self, setup: Setup) -> Locus<Setup> {
        Locus {
            f7c0: self.f7c0,
            f80: self.f80,
            f7d8: self.f7d8,
            f968: self.f968,
            f9f8: self.f9f8,
            f670: self.f670,
            fb78: self.fb78,
            fa78: self.fa78,
            f9b0: self.f9b0,
            fa18: self.fa18,
            fa38: self.fa38,
            f0: self.f0,
            setup,
            number: self.number,
            pair: self.pair,
            last: self.last,
        }
    }
}

impl State<()> {
    /// #115 0x548ce30
    #[inline(never)]
    pub fn with(self: Box<Self>, setup: Setup) -> Box<State<Setup>> {
        let state = *self;
        Box::new(State {
            fd88: state.fd88,
            f1108: state.f1108,
            f37f0: state.f37f0,
            f3830: state.f3830,
            f3858: state.f3858,
            f3908: state.f3908,
            f3a00: state.f3a00,
            f3a40: state.f3a40,
            f3a80: state.f3a80,
            f3ac0: state.f3ac0,
            f3ad8: state.f3ad8,
            f3af0: state.f3af0,
            f3c58: state.f3c58,
            f3ce8: state.f3ce8,
            f3d40: state.f3d40,
            f3d78: state.f3d78,
            f3d98: state.f3d98,
            f3e50: state.f3e50,
            f3f08: state.f3f08,
            f3f88: state.f3f88,
            f3fa8: state.f3fa8,
            f3fc8: state.f3fc8,
            f3ff8: state.f3ff8,
            f4018: state.f4018,
            f4038: state.f4038,
            f4058: state.f4058,
            f40a0: state.f40a0,
            f40c0: state.f40c0,
            f4138: state.f4138,
            f41a8: state.f41a8,
            f41e8: state.f41e8,
            f4200: state.f4200,
            f4288: state.f4288,
            f4294: state.f4294,
            f42a0: state.f42a0,
            f42b0: state.f42b0,
            fba0: state.fba0,
            locus: state.locus.join(setup),
            f4158: state.f4158,
            f4168: state.f4168,
            f4220: state.f4220,
            f10e8: state.f10e8,
            f4178: state.f4178,
            f4188: state.f4188,
            f4228: state.f4228,
            f4238: state.f4238,
            f10f8: state.f10f8,
            f4240: state.f4240,
            f4250: state.f4250,
            f4198: state.f4198,
            f37e0: state.f37e0,
            f41d8: state.f41d8,
            f42ac: state.f42ac,
            f4268: state.f4268,
            f4278: state.f4278,
        })
    }
}
