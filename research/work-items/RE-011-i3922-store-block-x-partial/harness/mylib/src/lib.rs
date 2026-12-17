#![forbid(unsafe_code)]
//! Clean-room MIT stand-ins for node 115 cross-crate helpers (relocation targets only).
#[repr(C)]
pub struct E32 { pub a: u64, pub b: u8, pub c: u64, pub d: u8 }
macro_rules! def_store_err96 {
    ($($v:ident),*) => {
        #[repr(align(16))]
        pub enum StoreErr { Payload([u8; 80]), StringPayload(String), $($v,)* E39(E32) }
    };
}
def_store_err96!(E02, E03, E04, E05, E06, E07, E08, E09, E10, E11, E12, E13, E14, E15, E16, E17, E18, E19, E20, E21, E22, E23, E24, E25, E26, E27, E28, E29, E30, E31, E32x, E33, E34, E35, E36, E37, E38);

pub struct HA { pub v: Vec<u8>, pub pad: [u64; 107] }
pub enum Header { A(HA), B(HA) }
pub struct RpcErr { pub code: i32, pub msg: std::borrow::Cow<'static, str>, pub data: Option<std::borrow::Cow<'static, str>>, pub extra: [u64; 20] }
pub struct X { pub base: Option<u128>, pub body: [u64; 60], pub name: String, pub tail: Vec<u64> }
#[inline(never)]
pub fn conv_err(e: StoreErr) -> RpcErr { let m = match e { StoreErr::StringPayload(s) => s, _ => String::new() }; RpcErr { code: -32000, msg: m.into(), data: None, extra: [0; 20] } }
#[inline(never)]
pub fn conv(h: Header, arg: u64) -> Result<Option<X>, RpcErr> { let v = match h { Header::A(a) | Header::B(a) => a.v }; let x = X { base: Some(arg as u128), body: [arg; 60], name: String::new(), tail: v.iter().map(|x| *x as u64).collect() }; if arg == 0 { return Err(RpcErr { code: 1, msg: "x".into(), data: None, extra: [0; 20] }); } Ok(Some(x)) }
