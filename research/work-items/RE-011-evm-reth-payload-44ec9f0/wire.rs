//! MIT. Legacy and EIP-1559 MessagePack writers, object-only model.
//! Each adapter represents a separate unresolved direct call.
use rethp::*;
use rmp::{encode::ValueWriteError, Marker};
use rmp_serde::encode::Error;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub struct Writer<'a> {
    _buf: &'a mut Vec<u8>,
    _flags: [u8; 3],
    named: bool,
}
macro_rules! bridge {
 ($f:ident,$g:ident,($($arg:ident:$t:ty),*),$result:ty) => {
 unsafe extern "Rust" {safe fn $g($($arg:$t),*) -> $result;}
 #[inline(never)] fn $f($($arg:$t),*) -> $result { $g($($arg),*) }
 }
}
type R = Result<(), Error>;
bridge!(map,map_impl,(w:&mut Writer,n:u32),Result<Marker,ValueWriteError>);
bridge!(array,array_impl,(w:&mut Writer,n:u32),Result<Marker,ValueWriteError>);
bridge!(key,key_impl,(w:&mut Writer,s:&str),Result<(),ValueWriteError>);
fn begin<'a, 'b>(w: &'a mut Writer<'b>, n: u32) -> Result<&'a mut Writer<'b>, Error> {
    if w.named {
        map(w, n)?;
    } else {
        array(w, n)?;
    }
    Ok(w)
}
#[inline(always)]
fn field<T>(w: &mut Writer, k: &str, v: &T, f: impl FnOnce(&mut Writer, &T) -> R) -> R {
    if w.named {
        key(w, k)?;
    }
    f(w, v)
}
#[inline(always)]
fn small(w: &mut Writer, v: &u64) -> R {
    quantity(&[*v], w)
}
#[inline(always)]
fn large(w: &mut Writer, v: &u128) -> R {
    price(&[*v as u64, (*v >> 64) as u64], w)
}
bridge!(quantity,q_impl,(v:&[u64;1],w:&mut Writer),R);
bridge!(price,p_impl,(v:&[u64;2],w:&mut Writer),R);
bridge!(chain,c_impl,(v:&[u64;2],w:&mut Writer),R);
bridge!(kind,k_impl,(v:&TxKind,w:&mut Writer),R);
bridge!(destination,d_impl,(w:&mut Writer,v:&TxKind),R);
bridge!(access,a_impl,(w:&mut Writer,v:&Vec<AccessListItem>),R);
bridge!(value,v_impl,(w:&mut Writer,k:&str,v:&[u64;4]),R);
bridge!(input,i_impl,(w:&mut Writer,k:&str,v:&Bytes),R);
// The two reads use the entire tag word. Model the wire row before
// inferring Rust validity constraints on that tag.
#[repr(C)]
pub struct Legacy {
    chain_id: [u64; 2],
    input: Bytes,
    gas_price: u128,
    value: [u64; 4],
    nonce: u64,
    gas_limit: u64,
    to: TxKind,
}
#[no_mangle]
pub fn legacy(t: &Legacy, w: &mut Writer) -> R {
    let w = begin(w, 7 - u32::from(t.chain_id[0] == 0))?;
    if t.chain_id[0] != 0 {
        field(w, "chainId", &t.chain_id, |w, v| chain(v, w))?;
    }
    field(w, "nonce", &t.nonce, small)?;
    field(w, "gasPrice", &t.gas_price, large)?;
    field(w, "gas", &t.gas_limit, small)?;
    field(w, "to", &t.to, |w, v| kind(v, w))?;
    value(w, "value", &t.value)?;
    input(w, "input", &t.input)?;
    Ok(())
}
#[no_mangle]
pub fn dynamic(t: &TxEip1559Wire, w: &mut Writer) -> R {
    let w = begin(w, 9)?;
    field(w, "chainId", &t.chain_id, small)?;
    field(w, "nonce", &t.nonce, small)?;
    field(w, "gas", &t.gas_limit, small)?;
    field(w, "maxFeePerGas", &t.max_fee_per_gas, large)?;
    field(
        w,
        "maxPriorityFeePerGas",
        &t.max_priority_fee_per_gas,
        large,
    )?;
    destination(w, &t.to)?;
    value(w, "value", &t.value)?;
    access(w, &t.access_list)?;
    input(w, "input", &t.input)?;
    Ok(())
}
fn main() {
    for f in [
        legacy as *const (),
        dynamic as *const (),
        map as *const (),
        array as *const (),
        key as *const (),
        value as *const (),
        input as *const (),
    ] {
        std::hint::black_box(f);
    }
}
