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

pub struct AbciStateInfoHandler {
    pub inner: Box<InnerState>,
}

#[derive(Clone, Copy)]
pub struct ReqCtx {
    pub a: NonZeroU64,
    pub b: u64,
}

#[derive(Clone, Copy)]
pub enum LocalMeta {
    Ctx(ReqCtx),
    Other(u64, u64),
    Other2(u64, u64),
}

pub trait StateOp {
    type Output;
    fn run(self, state: &u64) -> Self::Output;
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

pub struct OpArg<'a, A, R, const T: usize> {
    pub meta: &'a u64,
    pub arg: A,
    pub local: &'a LocalMeta,
    pub _p: core::marker::PhantomData<R>,
}
impl<'a, A, R: Default, const T: usize> StateOp for OpArg<'a, A, R, T> {
    type Output = R;
    #[inline(never)]
    fn run(self, s: &u64) -> R {
        std::hint::black_box((s, self.meta, &self.arg, self.local, T));
        std::hint::black_box(R::default())
    }
}

#[derive(Clone, Copy, Default)]
pub struct A9B(pub u64, pub bool);

#[derive(Clone, Copy)]
pub struct R80N(pub NonZeroU64, pub [u64; 9]);
impl Default for R80N {
    fn default() -> Self {
        Self(NonZeroU64::MIN, [0; 9])
    }
}

#[derive(Clone, Copy)]
pub struct R216N(pub NonZeroU64, pub [u64; 26]);
impl Default for R216N {
    fn default() -> Self {
        Self(NonZeroU64::MIN, [0; 26])
    }
}

impl AbciStateInfoHandler {
    async fn qa_ord<A: Copy, R: Default, const T: usize>(&self, arg: A, ctx: ReqCtx) -> R {
        let inner = &*self.inner;
        let meta = &inner.meta;
        let local = LocalMeta::Ctx(ctx);
        with_abci_state(
            &inner.lock,
            OpArg::<A, R, T> {
                meta,
                local: &local,
                arg,
                _p: core::marker::PhantomData,
            },
            false,
        )
    }

    #[inline(never)]
    fn antia<A: Copy, R: Default, const T: usize>(&self, ctx: ReqCtx, arg: A) -> R {
        with_abci_state(
            &self.inner.lock,
            OpArg::<A, R, T> {
                meta: &self.inner.meta,
                local: &LocalMeta::Other(ctx.b, 0),
                arg,
                _p: core::marker::PhantomData,
            },
            true,
        )
    }
}

#[derive(Clone, Copy)]
pub enum BridgeEventVariant {
    Deposit,
    InvalidatedWithdrawal,
    RequestedWithdrawal,
    FinalizedWithdrawal,
    FinalizedValidatorSetUpdate,
    RequestedValidatorSetUpdateEvent,
}

impl core::fmt::Display for BridgeEventVariant {
    #[inline(never)]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Deposit => f.pad("Deposit"),
            Self::InvalidatedWithdrawal => f.pad("InvalidatedWithdrawal"),
            Self::RequestedWithdrawal => f.pad("RequestedWithdrawal"),
            Self::FinalizedWithdrawal => f.pad("FinalizedWithdrawal"),
            Self::FinalizedValidatorSetUpdate => f.pad("FinalizedValidatorSetUpdate"),
            Self::RequestedValidatorSetUpdateEvent => f.pad("RequestedValidatorSetUpdateEvent"),
        }
    }
}

pub fn main() {
    let ev = std::hint::black_box(BridgeEventVariant::Deposit);
    let _ = std::hint::black_box(format!("{ev}"));
    let h = AbciStateInfoHandler {
        inner: Box::new(InnerState {
            _pad0: [0; 0x10],
            meta: 0,
            _pad1: [0; 0x128],
            lock: 0,
        }),
    };
    let ctx = std::hint::black_box(ReqCtx {
        a: NonZeroU64::MIN,
        b: 2,
    });
    let a = std::hint::black_box(A9B(1, false));
    let _: Pin<Box<dyn Future<Output = R80N> + '_>> =
        std::hint::black_box(Box::pin(h.qa_ord::<A9B, R80N, 1>(a, ctx)));
    let _: Pin<Box<dyn Future<Output = R216N> + '_>> =
        std::hint::black_box(Box::pin(h.qa_ord::<A9B, R216N, 2>(a, ctx)));
    if std::hint::black_box(false) {
        let _ = std::hint::black_box(h.antia::<A9B, R80N, 1>(ctx, a));
        let _ = std::hint::black_box(h.antia::<A9B, R216N, 2>(ctx, a));
    }
}
