#![forbid(unsafe_code)]
#![allow(dead_code)]

use core::future::Future;
use core::num::NonZeroU64;
use core::pin::Pin;

#[repr(C)]
pub struct InnerState {
    _pad0: [u8; 0x10],
    pub meta: u64,
    _pad1: [u8; 0x128],
    pub lock: u64,
}
impl Default for InnerState {
    fn default() -> Self {
        Self {
            _pad0: [0; 0x10],
            meta: 0,
            _pad1: [0; 0x128],
            lock: 0,
        }
    }
}

pub struct AbciStateInfoHandler {
    pub inner: Box<InnerState>,
}

#[derive(Clone, Copy)]
pub struct ReqCtxN(pub NonZeroU64, pub u64);
impl Default for ReqCtxN {
    fn default() -> Self {
        Self(NonZeroU64::MIN, 0)
    }
}

static DUMMY_CTX: u8 = 0;
#[derive(Clone, Copy)]
pub struct ReqCtxPP(pub &'static u8, pub &'static u8);
impl Default for ReqCtxPP {
    fn default() -> Self {
        Self(&DUMMY_CTX, &DUMMY_CTX)
    }
}

#[derive(Clone, Copy, Default)]
pub struct ReqCtxPlain(pub u64, pub u64);

#[derive(Clone, Copy)]
pub enum LocalMeta<'a> {
    Ctx(&'a str),
    Ctx2(ReqCtxN),
    Ctx3(ReqCtxPP),
    CtxP(ReqCtxPlain),
    Other(u64),
}

pub trait StateOp {
    type Output;
    fn run(self, s: &u64) -> Self::Output;
}

#[inline(never)]
#[track_caller]
fn with_abci_state<O: StateOp>(lock: &u64, op: O, flag: bool) -> O::Output {
    let loc = core::panic::Location::caller();
    if std::hint::black_box(flag) {
        panic!("abci {:?}", loc);
    }
    std::hint::black_box(op.run(std::hint::black_box(lock)))
}

pub struct Op0<'a, R, const T: usize> {
    pub meta: &'a u64,
    pub local: &'a LocalMeta<'a>,
    pub _p: core::marker::PhantomData<R>,
}
impl<'a, R: Default, const T: usize> StateOp for Op0<'a, R, T> {
    type Output = R;
    #[inline(never)]
    fn run(self, s: &u64) -> R {
        std::hint::black_box((s, self.meta, self.local, T));
        std::hint::black_box(R::default())
    }
}

pub struct OpArg<'a, A, R, const T: usize> {
    pub meta: &'a u64,
    pub local: &'a LocalMeta<'a>,
    pub arg: A,
    pub _p: core::marker::PhantomData<R>,
}
impl<'a, A, R: Default, const T: usize> StateOp for OpArg<'a, A, R, T> {
    type Output = R;
    #[inline(never)]
    fn run(self, s: &u64) -> R {
        std::hint::black_box((s, self.meta, self.local, &self.arg, T));
        std::hint::black_box(R::default())
    }
}

pub struct NoopGuard(pub bool);
impl Drop for NoopGuard {
    #[inline(always)]
    fn drop(&mut self) {}
}

#[derive(Clone, Copy, Default)]
pub struct A20(pub [u8; 20]);
#[derive(Clone, Copy, Default)]
pub struct A40(pub [u64; 5]);
#[derive(Clone, Copy)]
pub enum E21 {
    A([u8; 20]),
    B,
}
impl Default for E21 {
    fn default() -> Self {
        Self::B
    }
}
#[derive(Clone, Copy, Default)]
pub struct A9B(pub u64, pub bool);

pub struct S64Drop(pub String, pub [u64; 5]);
impl Default for S64Drop {
    fn default() -> Self {
        Self(String::new(), [0; 5])
    }
}
impl Drop for S64Drop {
    #[inline(never)]
    fn drop(&mut self) {
        std::hint::black_box(&mut self.1);
    }
}

macro_rules! def_info_resp {
    ($($v:ident),* $(,)?) => {
        #[repr(align(16))]
        pub enum InfoResp112 {
            Payload([u8; 6], u64, u64, u64, [u128; 5]),
            $($v,)*
        }
        impl Default for InfoResp112 {
            fn default() -> Self { Self::Payload([0; 6], 0, 0, 0, [0; 5]) }
        }
        impl Drop for InfoResp112 { #[inline(always)] fn drop(&mut self) {} }
    };
}
def_info_resp!(
    V001,V002,V003,V004,V005,V006,V007,V008,V009,V010,V011,V012,V013,V014,V015,V016,V017,V018,V019,V020,
    V021,V022,V023,V024,V025,V026,V027,V028,V029,V030,V031,V032,V033,V034,V035,V036,V037,V038,V039,V040,
    V041,V042,V043,V044,V045,V046,V047,V048,V049,V050,V051,V052,V053,V054,V055,V056,V057,V058,V059,V060,
    V061,V062,V063,V064,V065,V066,V067,V068,V069,V070,V071,V072,V073,V074,V075,V076,V077,V078,V079,V080,
    V081,V082,V083,V084,V085,V086,V087,V088,V089,V090,V091,V092,V093,V094,V095,V096,V097,V098,V099,V100,
    V101,V102,V103,V104,V105,V106,V107,V108,V109,V110,V111,V112,V113,V114,V115,V116,V117,V118,V119,V120,
    V121,V122,V123,V124,V125,V126,V127,V128,V129,V130,V131,V132,V133,V134,V135,V136,V137,V138,V139,V140,
    V141,V142,V143,V144,V145,V146,V147,V148,V149,V150,V151,V152,V153,V154,V155,V156,V157,V158,V159,V160,
    V161,V162,V163,V164,V165,V166,V167,V168,V169,V170,V171,V172,V173,V174,V175,V176,V177,V178,V179,V180,
    V181,V182,V183,V184,V185,V186,V187,V188,V189,V190,V191,V192,V193,V194,V195,V196,V197,V198,V199,V200,
    V201,V202,V203,V204,V205,V206,V207,V208,V209,V210,V211,V212,V213,V214,V215,V216,V217,V218,V219,V220,
    V221,V222,V223,V224,V225,V226,V227,V228,V229,V230,V231,V232,V233,V234,V235,V236,V237,V238,V239,V240,
    V241,V242,V243,V244,V245,V246,V247,V248,V249,V250,V251,V252,V253,V254,V255,V256,V257,V258,V259,V260,
    V261,V262,V263,V264,V265,V266,V267,V268,V269,V270,V271,V272,V273,V274,V275,V276,V277,V278,V279,V280,
    V281,V282,V283,V284,V285,V286,V287,V288,V289,V290,V291,V292,V293,V294,V295,V296,V297,V298,V299,V300,
    V301,V302,V303,V304,V305,V306,V307,V308,V309,V310,V311,V312,V313,V314,V315,V316,V317,V318,V319,V320,
    V321,V322,V323,V324,V325,V326,V327,V328,V329,V330,V331,V332,V333,V334,V335,V336,V337,V338,V339,V340,
    V341,V342,V343,V344,V345,V346,V347,V348,V349,V350,V351,V352,V353,V354,V355,V356,V357,V358,V359,V360,
    V361,V362,V363,V364,V365,V366,V367,V368,V369,V370,V371,V372,V373,V374,V375,V376,V377,V378,V379,V380,
    V381,V382,V383,V384,V385,V386,V387,V388,V389,V390,V391,V392,V393,V394,V395,V396,V397,V398,V399,V400,
    V401,V402,V403,V404,V405,V406,V407,V408,V409,V410,V411,V412,V413,V414,V415,V416,V417,V418
);

#[repr(u128)]
pub enum Res128 {
    Ok([u64; 14]),
    Err(InfoResp112),
}
impl Default for Res128 {
    fn default() -> Self {
        Self::Ok([0; 14])
    }
}
impl Drop for Res128 {
    #[inline(always)]
    fn drop(&mut self) {}
}

#[derive(Default)]
pub struct RUnit;
impl Drop for RUnit {
    #[inline(always)]
    fn drop(&mut self) {}
}

#[derive(Clone, Copy, Default)]
#[repr(u8)]
pub enum Enum5 {
    #[default]
    A = 0,
    B = 1,
    C = 2,
    D = 3,
    E = 4,
}

#[derive(Clone, Copy, Default)]
#[repr(u8)]
pub enum Enum3 {
    #[default]
    A = 0,
    B = 1,
    C = 2,
}

#[repr(u32)]
pub enum Ret3Big {
    A([u64; 4]),
    B([u64; 4]),
    C([u64; 4]),
}
impl Default for Ret3Big {
    fn default() -> Self {
        Self::A([0; 4])
    }
}

#[inline(never)]
fn make_vec_resp(s: &InnerState, tag: &str) -> Vec<u8> {
    std::hint::black_box((s, tag));
    std::hint::black_box(Vec::new())
}

#[inline(never)]
fn make_ret3_resp(s: &InnerState, ctx: &str, flag: bool) -> Ret3Big {
    std::hint::black_box((s, ctx, flag));
    std::hint::black_box(Ret3Big::default())
}

macro_rules! def_bp_inner {
    ($inner:ident, $A:ty, $R:ty, $T:literal) => {
        pub fn $inner<'a>(&'a self, arg: $A, ctx: &'a str) -> Pin<Box<dyn Future<Output = $R> + Send + 'a>> {
            Box::pin(async move {
                if let Some(__ret) = None::<$R> { #[allow(unreachable_code)] return __ret; }
                let __self = self;
                let arg = arg;
                let ctx = ctx;
                let __ret: $R = {
                    let inner = &__self.inner;
                    let meta = &inner.meta;
                    let local = LocalMeta::Ctx(ctx);
                    with_abci_state(
                        &inner.lock,
                        OpArg::<$A, $R, $T> { meta, local: &local, arg, _p: core::marker::PhantomData },
                        false,
                    )
                };
                #[allow(unreachable_code)]
                __ret
            })
        }
    };
}

macro_rules! def_bp_str {
    ($inner:ident, $A:ty, $R:ty, $T:literal) => {
        pub fn $inner<'a>(arg: $A, ctx: ReqCtxPP, this: &'a Self) -> Pin<Box<dyn Future<Output = $R> + Send + 'a>> {
            Box::pin(async move {
                if let Some(__ret) = None::<$R> { #[allow(unreachable_code)] return __ret; }
                let arg = arg;
                let ctx = ctx;
                let __self = this;
                let __ret: $R = {
                    let inner = &__self.inner;
                    let meta = &inner.meta;
                    let local = LocalMeta::Ctx3(ctx);
                    with_abci_state(
                        &inner.lock,
                        OpArg::<$A, $R, $T> { meta, local: &local, arg, _p: core::marker::PhantomData },
                        false,
                    )
                };
                #[allow(unreachable_code)]
                __ret
            })
        }
    };
}

impl AbciStateInfoHandler {
    fn q_bp_str_u32<'a>(&'a self, arg: String, extra: u32, ctx: &'a str) -> Pin<Box<dyn Future<Output = Res128> + Send + 'a>> {
        Box::pin(async move {
            if let Some(__ret) = None::<Res128> { #[allow(unreachable_code)] return __ret; }
            let __self = self;
            let arg = arg;
            let extra = extra;
            let ctx = ctx;
            let __ret: Res128 = {
                let inner = &__self.inner;
                let meta = &inner.meta;
                let local = LocalMeta::Ctx(ctx);
                with_abci_state(
                    &inner.lock,
                    OpArg::<(String, u32), Res128, 2> { meta, local: &local, arg: (arg, extra), _p: core::marker::PhantomData },
                    false,
                )
            };
            #[allow(unreachable_code)]
            __ret
        })
    }

    #[inline(always)]
    pub fn inner_outer_str_u32<'a>(&'a self, arg: String, extra: u32, ctx: &'a str) -> Pin<Box<dyn Future<Output = Res128> + Send + 'a>> {
        Box::pin(async move {
            if let Some(__ret) = None::<Res128> { #[allow(unreachable_code)] return __ret; }
            let __self = self;
            let arg = arg;
            let extra = extra;
            let ctx = ctx;
            let __ret: Res128 = { __self.q_bp_str_u32(arg, extra, ctx).await };
            #[allow(unreachable_code)]
            __ret
        })
    }

    // Final 2/54 outer wrappers (0x2981c80, 0x2983120 = 411 B x2)
    pub fn q_a20_e5<'a>(&'a self, arg: A20, ctx: &'a str) -> Pin<Box<dyn Future<Output = Enum5> + Send + 'a>> {
        Box::pin(async move {
            if let Some(__ret) = None::<Enum5> { #[allow(unreachable_code)] return __ret; }
            let __self = self;
            let arg = arg;
            let ctx = ctx;
            let __ret: Enum5 = {
                let inner = &__self.inner;
                let meta = &inner.meta;
                let local = LocalMeta::Ctx(ctx);
                with_abci_state(
                    &inner.lock,
                    OpArg::<A20, Enum5, 21> { meta, local: &local, arg, _p: core::marker::PhantomData },
                    false,
                )
            };
            #[allow(unreachable_code)]
            __ret
        })
    }

    #[inline(never)]
    fn outer_a20_e5<'a>(&'a self, arg: A20, ctx: &'a str) -> impl Future<Output = Enum5> + Send + 'a {
        async move {
            let __self = self;
            let _g = NoopGuard(false);
            let arg = arg;
            let ctx = ctx;
            __self.q_a20_e5(arg, ctx).await
        }
    }

    pub fn q_a20_e3<'a>(&'a self, arg: A20, ctx: &'a str) -> Pin<Box<dyn Future<Output = Enum3> + Send + 'a>> {
        Box::pin(async move {
            if let Some(__ret) = None::<Enum3> { #[allow(unreachable_code)] return __ret; }
            let __self = self;
            let arg = arg;
            let ctx = ctx;
            let __ret: Enum3 = {
                let inner = &__self.inner;
                let meta = &inner.meta;
                let local = LocalMeta::Ctx(ctx);
                with_abci_state(
                    &inner.lock,
                    OpArg::<A20, Enum3, 22> { meta, local: &local, arg, _p: core::marker::PhantomData },
                    false,
                )
            };
            #[allow(unreachable_code)]
            __ret
        })
    }

    #[inline(never)]
    fn outer_a20_e3<'a>(&'a self, arg: A20, ctx: &'a str) -> impl Future<Output = Enum3> + Send + 'a {
        async move {
            let __self = self;
            let _g = NoopGuard(false);
            let arg = arg;
            let ctx = ctx;
            __self.q_a20_e3(arg, ctx).await
        }
    }

    // Direct-await handlers: 0x2a6a660 (376 B, :693:1) & 0x29691a0 (401 B, :664:120)
    #[inline(always)]
    fn inner_outcome_meta<'a>(&'a self, tag: &'a str) -> Pin<Box<dyn Future<Output = Vec<u8>> + Send + 'a>> {
        Box::pin(async move { make_vec_resp(&self.inner, tag) })
    }

    #[inline(never)]
    async fn outcome_meta_compute(&self) -> Vec<u8> {
        self.inner_outcome_meta("outcome_meta_compute").await
    }

    #[inline(always)]
    fn inner_664_leaf<'a>(&'a self, ctx: &'a str, flag: bool) -> Pin<Box<dyn Future<Output = Ret3Big> + Send + 'a>> {
        Box::pin(async move { make_ret3_resp(&self.inner, ctx, flag) })
    }

    #[inline(always)]
    fn inner_664_mid<'a>(&'a self, flag: bool, ctx: &'a str) -> Pin<Box<dyn Future<Output = Ret3Big> + Send + 'a>> {
        Box::pin(async move {
            let __self = self;
            let flag = flag;
            let ctx = ctx;
            let _g = NoopGuard(false);
            __self.inner_664_leaf(ctx, flag).await
        })
    }

    #[inline(never)]
    async fn handler_664(&self, flag: bool, ctx: &str) -> Ret3Big {
        self.inner_664_mid(flag, ctx).await
    }

    #[inline(never)]
    pub fn drive_direct<'a>(&'a self, ctx: &'a str, flag: bool) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            match std::hint::black_box(0u32) {
                0 => { let _ = std::hint::black_box(self.outcome_meta_compute().await); }
                1 => { let _ = std::hint::black_box(self.handler_664(flag, ctx).await); }
                2 => { let _ = std::hint::black_box(self.outer_a20_e5(std::hint::black_box(A20::default()), ctx).await); }
                _ => { let _ = std::hint::black_box(self.outer_a20_e3(std::hint::black_box(A20::default()), ctx).await); }
            }
        })
    }

    #[inline(never)]
    pub fn drive_direct_2<'a>(&'a self, ctx: &'a str, flag: bool) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            match std::hint::black_box(1u32) {
                0 => { let _ = std::hint::black_box(self.handler_664(flag, ctx).await); }
                1 => { let _ = std::hint::black_box(self.outcome_meta_compute().await); }
                2 => { let _ = std::hint::black_box(self.outer_a20_e3(std::hint::black_box(A20::default()), ctx).await); }
                _ => { let _ = std::hint::black_box(self.outer_a20_e5(std::hint::black_box(A20::default()), ctx).await); }
            }
        })
    }

    // Inner helpers for Box::pin constructors
    pub fn q_bp_0<'a>(&'a self, ctx: &'a str) -> Pin<Box<dyn Future<Output = u64> + Send + 'a>> {
        Box::pin(async move {
            if let Some(__ret) = None::<u64> { #[allow(unreachable_code)] return __ret; }
            let __self = self;
            let ctx = ctx;
            let __ret: u64 = {
                let inner = &__self.inner;
                let meta = &inner.meta;
                let local = LocalMeta::Ctx(ctx);
                with_abci_state(
                    &inner.lock,
                    Op0::<u64, 10> { meta, local: &local, _p: core::marker::PhantomData },
                    false,
                )
            };
            #[allow(unreachable_code)]
            __ret
        })
    }

    def_bp_inner!(q_bp_bool, bool, u64, 11);
    def_bp_inner!(q_bp_u64, u64, u64, 12);
    def_bp_inner!(q_bp_a20, A20, u64, 13);
    def_bp_inner!(q_bp_e21, E21, u64, 14);
    def_bp_inner!(q_bp_a40, A40, u64, 15);

    pub fn q_bp_a9b<'a>(&'a self, arg: A9B, ctx: ReqCtxPlain) -> Pin<Box<dyn Future<Output = u64> + Send + 'a>> {
        Box::pin(async move {
            if let Some(__ret) = None::<u64> { #[allow(unreachable_code)] return __ret; }
            let __self = self;
            let arg = arg;
            let ctx = ctx;
            let __ret: u64 = {
                let inner = &__self.inner;
                let meta = &inner.meta;
                let local = LocalMeta::CtxP(ctx);
                with_abci_state(
                    &inner.lock,
                    OpArg::<A9B, u64, 16> { meta, local: &local, arg, _p: core::marker::PhantomData },
                    false,
                )
            };
            #[allow(unreachable_code)]
            __ret
        })
    }

    def_bp_str!(q_bp_str, String, InfoResp112, 17);
    def_bp_str!(q_bp_str24, (String, [u64; 3]), InfoResp112, 18);
    def_bp_str!(q_bp_s64d, S64Drop, RUnit, 19);

    #[inline(never)]
    pub fn anti_all(&self) {
        let l = LocalMeta::Other(1);
        macro_rules! aa {
            ($A:ty, $R:ty, $T:literal) => {
                let _ = std::hint::black_box(with_abci_state(
                    &self.inner.lock,
                    OpArg::<$A, $R, $T> { meta: &self.inner.meta, local: &l, arg: <$A>::default(), _p: core::marker::PhantomData },
                    true,
                ));
            };
        }
        let _ = std::hint::black_box(with_abci_state(
            &self.inner.lock,
            Op0::<u64, 10> { meta: &self.inner.meta, local: &l, _p: core::marker::PhantomData },
            true,
        ));
        aa!(bool, u64, 11);
        aa!(u64, u64, 12);
        aa!(A20, u64, 13);
        aa!(E21, u64, 14);
        aa!(A40, u64, 15);
        aa!(A9B, u64, 16);
        aa!(String, InfoResp112, 17);
        aa!((String, [u64; 3]), InfoResp112, 18);
        aa!(S64Drop, RUnit, 19);
        aa!((String, u32), Res128, 2);
        aa!(A20, Enum5, 21);
        aa!(A20, Enum3, 22);
    }
}

// --- Cross-crate error conversion & response types for evm_rpc/src/evm_rpc.rs ---
pub struct EvmReqCtx {
    pub id: u64,
}

#[derive(Clone, Copy, Default)]
pub struct Extra17(pub bool, pub [u8; 16]);

#[repr(align(16))]
pub enum LimitErr96 {
    V0([u8; 80]),
    V1([u8; 80]),
    V2(String),
}
impl Default for LimitErr96 {
    fn default() -> Self {
        Self::V0([0; 80])
    }
}

pub struct RpcErr952(pub [u64; 119]);
impl Default for RpcErr952 {
    fn default() -> Self {
        Self([0; 119])
    }
}
impl Drop for RpcErr952 {
    #[inline(always)]
    fn drop(&mut self) {}
}

pub enum RpcOk3 {
    V0([u64; 119]),
    V1([u64; 119]),
    V2([u64; 119]),
}
impl Default for RpcOk3 {
    fn default() -> Self {
        Self::V0([0; 119])
    }
}
impl Drop for RpcOk3 {
    #[inline(always)]
    fn drop(&mut self) {}
}
pub type RpcResp960 = Result<RpcOk3, RpcErr952>;

#[inline(never)]
pub fn convert_limit_err(e: LimitErr96) -> RpcErr952 {
    if std::hint::black_box(false) {
        panic!("conv");
    }
    std::hint::black_box(e);
    std::hint::black_box(RpcErr952::default())
}
impl From<LimitErr96> for RpcErr952 {
    #[inline(always)]
    fn from(e: LimitErr96) -> Self {
        convert_limit_err(e)
    }
}

#[repr(align(16))]
pub struct RpcErr544(pub [u128; 34]);
impl Default for RpcErr544 {
    fn default() -> Self {
        Self([0; 34])
    }
}
impl Drop for RpcErr544 {
    #[inline(always)]
    fn drop(&mut self) {}
}

#[repr(u128)]
pub enum RpcOk560 {
    V0([u128; 34]),
    V1([u128; 34]),
    V2([u128; 34]),
}
impl Default for RpcOk560 {
    fn default() -> Self {
        Self::V0([0; 34])
    }
}
impl Drop for RpcOk560 {
    #[inline(always)]
    fn drop(&mut self) {}
}
pub type RpcResp560 = Result<RpcOk560, RpcErr544>;

#[inline(never)]
pub fn convert_limit_err_544(e: LimitErr96) -> RpcErr544 {
    if std::hint::black_box(false) {
        panic!("conv544");
    }
    std::hint::black_box(e);
    std::hint::black_box(RpcErr544::default())
}
impl From<LimitErr96> for RpcErr544 {
    #[inline(always)]
    fn from(e: LimitErr96) -> Self {
        convert_limit_err_544(e)
    }
}
