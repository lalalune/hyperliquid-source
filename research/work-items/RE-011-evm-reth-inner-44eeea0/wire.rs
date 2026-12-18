//! MIT. SealedBlockWire and TransactionSignedWire MessagePack writers, object-only model.
//! Each adapter represents a separate unresolved direct call.
use hlevm::{BlockBodyWire, SealedBlockWire, SealedHeaderWire};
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
bridge!(hash,hash_impl,(v:&[u8;32],w:&mut Writer),R);
bridge!(header,header_impl,(v:&Header,w:&mut Writer),R);
bridge!(tx,tx_impl,(w:&mut Writer,v:&Vec<TransactionSignedWire>),R);
bridge!(ommers,ommers_impl,(w:&mut Writer,v:&Vec<Header>),R);
bridge!(none,none_impl,(w:&mut Writer),R);
bridge!(withdraw,withdraw_impl,(w:&mut Writer,s:&str,v:&Vec<Withdrawal>),R);
unsafe extern "Rust" {
    safe fn start_impl<'a, 'b>(
        w: &'a mut Writer<'b>,
        name: &str,
        n: usize,
    ) -> Result<&'a mut Writer<'b>, Error>;
}
#[inline(never)]
fn start<'a, 'b>(w: &'a mut Writer<'b>, name: &str, n: usize) -> Result<&'a mut Writer<'b>, Error> {
    start_impl(w, name, n)
}
#[inline(always)]
fn begin<'a, 'b>(w: &'a mut Writer<'b>) -> Result<&'a mut Writer<'b>, Error> {
    if w.named {
        map(w, 2)?;
    } else {
        array(w, 2)?;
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
fn sealed(h: &SealedHeaderWire, w: &mut Writer) -> R {
    let w = begin(w)?;
    field(w, "hash", &h.hash, |w, v| hash(v, w))?;
    field(w, "header", &h.header, |w, v| header(v, w))?;
    Ok(())
}
#[inline(always)]
fn body(b: &BlockBodyWire, w: &mut Writer) -> R {
    let w = start(w, "BlockBodyWire", 3)?;
    field(w, "transactions", &b.transactions, tx)?;
    field(w, "ommers", &b.ommers, ommers)?;
    field(w, "withdrawals", &b.withdrawals, |w, value| match value {
        Some(v) => withdraw(w, "Withdrawals", v),
        None => none(w),
    })?;
    Ok(())
}
#[no_mangle]
pub fn inner(b: &SealedBlockWire, w: &mut Writer) -> R {
    let w = begin(w)?;
    field(w, "header", &b.header, |w, v| sealed(v, w))?;
    field(w, "body", &b.body, |w, v| body(v, w))?;
    Ok(())
}
bridge!(signature,sig_impl,(v:&Signature,w:&mut Writer),R);
bridge!(legacy,legacy_impl,(v:&TxLegacyWire,w:&mut Writer),R);
bridge!(eip2930,eip2930_impl,(v:&TxEip2930Wire,w:&mut Writer),R);
bridge!(eip1559,eip1559_impl,(v:&TxEip1559Wire,w:&mut Writer),R);
bridge!(eip4844,eip4844_impl,(v:&TxEip4844Wire,w:&mut Writer),R);
bridge!(eip7702,eip7702_impl,(v:&TxEip7702<SignedAuthorizationWire>,w:&mut Writer),R);

#[inline(always)]
fn variant<T>(w: &mut Writer, k: &str, v: &T, f: impl FnOnce(&T, &mut Writer) -> R) -> R {
    map(w, 1)?;
    key(w, k)?;
    f(v, w)
}
#[inline(always)]
fn tagged(w: &mut Writer, t: &TransactionWire) -> R {
    match t {
        TransactionWire::Legacy(v) => variant(w, "Legacy", v, legacy),
        TransactionWire::Eip2930(v) => variant(w, "Eip2930", v, eip2930),
        TransactionWire::Eip1559(v) => variant(w, "Eip1559", v, eip1559),
        TransactionWire::Eip4844(v) => variant(w, "Eip4844", v, eip4844),
        TransactionWire::Eip7702(v) => variant(w, "Eip7702", v, eip7702),
    }
}
#[no_mangle]
pub fn signed(b: &TransactionSignedWire, w: &mut Writer) -> R {
    let w = begin(w)?;
    field(w, "signature", &b.signature, |w, v| signature(v, w))?;
    field(w, "transaction", &b.transaction, tagged)?;
    Ok(())
}

fn main() {
    std::hint::black_box(signed as *const ());
    std::hint::black_box(inner as *const ());
    std::hint::black_box(map as *const ());
    std::hint::black_box(array as *const ());
    std::hint::black_box(key as *const ());
    std::hint::black_box(start as *const ());
    std::hint::black_box(withdraw as *const ());
}
