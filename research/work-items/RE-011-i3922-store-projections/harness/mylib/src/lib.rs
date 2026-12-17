#![forbid(unsafe_code)]
//! Clean-room MIT stand-ins for node 115 cross-crate helpers (relocation targets only).
#[repr(C)]
pub struct E32 {
    pub a: u64,
    pub b: u8,
    pub c: u64,
    pub d: u8,
}
macro_rules! def_store_err96 {
    ($($v:ident),*) => {
        #[repr(align(16))]
        pub enum StoreErr { Payload([u8; 80]), StringPayload(String), $($v,)* E39(E32) }
    };
}
def_store_err96!(
    E02, E03, E04, E05, E06, E07, E08, E09, E10, E11, E12, E13, E14, E15, E16, E17, E18, E19, E20,
    E21, E22, E23, E24, E25, E26, E27, E28, E29, E30, E31, E32x, E33, E34, E35, E36, E37, E38
);

#[repr(C)]
pub struct AHeader {
    pub opt: Option<u64>,
    pub pad1: [u64; 6],
    pub extra_data: bytes::Bytes,
    pub rest: [u64; 84],
}
pub struct Tx150 {
    pub a: bytes::Bytes,
    pub b: Vec<u8>,
    pub pad: [u64; 35],
}
pub struct W30 {
    pub a: [u64; 6],
}
pub struct ABody {
    pub transactions: Vec<Tx150>,
    pub ommers: Vec<AHeader>,
    pub withdrawals: Option<Vec<W30>>,
}
#[repr(C)]
pub struct ABlock {
    pub header: AHeader,
    pub seal: [u64; 6],
    pub body: ABody,
}
pub struct RpcErr {
    pub code: i32,
    pub msg: std::borrow::Cow<'static, str>,
    pub data: Option<std::borrow::Cow<'static, str>>,
}
pub struct TransactionAt {
    pub base: Option<u128>,
    pub body: [u64; 60],
    pub name: String,
    pub tail: Vec<u64>,
}
#[inline(never)]
pub fn conv_err(e: StoreErr) -> RpcErr {
    let m = match e {
        StoreErr::StringPayload(s) => s,
        _ => String::new(),
    };
    RpcErr {
        code: -32000,
        msg: m.into(),
        data: None,
    }
}
#[inline(never)]
pub fn transaction(h: ABlock, arg: u64) -> Result<Option<TransactionAt>, RpcErr> {
    let v = h.body.transactions.len();
    drop(h);
    let x = TransactionAt {
        base: Some(arg as u128),
        body: [arg; 60],
        name: String::new(),
        tail: vec![v as u64; v],
    };
    if arg == 0 {
        return Err(RpcErr {
            code: 1,
            msg: "x".into(),
            data: None,
        });
    }
    Ok(Some(x))
}
impl From<StoreErr> for RpcErr {
    fn from(e: StoreErr) -> Self {
        conv_err(e)
    }
}

pub struct RpcView {
    pub base: Option<u64>,
    pub body: [u64; 115],
    pub txs: Vec<Tx150>,
}

#[inline(never)]
pub fn project(h: ABlock, full: bool) -> Result<RpcView, RpcErr> {
    let v = h.body.transactions.len();
    drop(h);
    if v == 0 {
        return Err(RpcErr { code: 1, msg: "empty".into(), data: None });
    }
    Ok(RpcView { base: Some(full as u64), body: [v as u64; 115], txs: Vec::new() })
}
