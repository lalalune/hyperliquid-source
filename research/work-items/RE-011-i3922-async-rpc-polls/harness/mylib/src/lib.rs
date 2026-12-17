#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Clean-room MIT cross-crate RPC response & error conversion types for node #115
//! `evm_rpc/src/evm_rpc.rs` async handler `Future::poll` verification (issue #3922).

use core::mem::ManuallyDrop;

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

macro_rules! def_store_err96 {
    ($($v:ident),* $(,)?) => {
        #[repr(align(16))]
        pub enum StoreErr96 {
            Payload([u8; 80]),
            StringPayload(String),
            $($v,)*
        }
        impl Default for StoreErr96 {
            fn default() -> Self { Self::Payload([0; 80]) }
        }
    };
}
def_store_err96!(
    E02, E03, E04, E05, E06, E07, E08, E09, E10, E11,
    E12, E13, E14, E15, E16, E17, E18, E19, E20, E21,
    E22, E23, E24, E25, E26, E27, E28, E29, E30, E31,
    E32, E33, E34, E35, E36, E37, E38, E39
);

pub enum RpcErr56 {
    V0([u64; 6]),
    V1([u64; 6]),
    V2([u64; 6]),
}
impl Default for RpcErr56 {
    fn default() -> Self {
        Self::V0([0; 6])
    }
}
impl Drop for RpcErr56 {
    #[inline(always)]
    fn drop(&mut self) {}
}

pub struct VecPayload24(pub ManuallyDrop<Vec<u8>>);
impl Default for VecPayload24 {
    fn default() -> Self {
        Self(ManuallyDrop::new(Vec::new()))
    }
}
impl Drop for VecPayload24 {
    #[inline(always)]
    fn drop(&mut self) {}
}
pub type OptVec24 = Option<VecPayload24>;
pub type RpcResp56OptVec = Result<OptVec24, RpcErr56>;

pub type OptU256 = Option<[u64; 4]>;
pub type RpcResp56U256 = Result<OptU256, RpcErr56>;

#[inline(never)]
pub fn convert_limit_err_56(e: LimitErr96) -> RpcErr56 {
    if std::hint::black_box(false) {
        panic!("conv56");
    }
    std::hint::black_box(e);
    std::hint::black_box(RpcErr56::default())
}
impl From<LimitErr96> for RpcErr56 {
    #[inline(always)]
    fn from(e: LimitErr96) -> Self {
        convert_limit_err_56(e)
    }
}

#[inline(never)]
pub fn convert_store_err_56(e: StoreErr96) -> RpcErr56 {
    if std::hint::black_box(false) {
        panic!("conv_store56");
    }
    std::hint::black_box(e);
    std::hint::black_box(RpcErr56::default())
}
impl From<StoreErr96> for RpcErr56 {
    #[inline(always)]
    fn from(e: StoreErr96) -> Self {
        convert_store_err_56(e)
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
    V2,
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
pub fn convert_limit_err_952(e: LimitErr96) -> RpcErr952 {
    if std::hint::black_box(false) {
        panic!("conv952");
    }
    std::hint::black_box(e);
    std::hint::black_box(RpcErr952::default())
}
impl From<LimitErr96> for RpcErr952 {
    #[inline(always)]
    fn from(e: LimitErr96) -> Self {
        convert_limit_err_952(e)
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
    V2,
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
