//! RE-005 #3912. Static probe of two tagged, owned-buffer MessagePack writers.
#![allow(dead_code)]
use rmp_serde::encode::Error;
use std::hint::black_box;
use std::num::NonZeroU32;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Only the Vec and named flag are used here. Other fields model the rmp-serde config.
struct Output {
    bytes: Vec<u8>,
    depth: u16,
    human: bool,
    named: bool,
    mode: rmp_serde::config::BytesMode,
}
const _: () = assert!(std::mem::offset_of!(Output, named) == 27);
impl Output {
    #[inline(always)]
    fn map_key(&self) -> bool {
        #[cfg(ordinary)]
        {
            self.named
        }
        #[cfg(not(ordinary))]
        {
            // SAFETY: A Rust bool has one initialized byte, 0 or 1.
            // Inspect its representation for the tag and first key tests.
            let b = unsafe { std::ptr::addr_of!(self.named).cast::<u8>().read() };
            b == 1
        }
    }
    #[inline(always)]
    fn boolean(&mut self, flag: bool) {
        self.bytes.reserve(1);
        let n = self.bytes.len();
        let m = if flag {
            rmp::Marker::True
        } else {
            rmp::Marker::False
        };
        let byte = m.to_u8();
        // SAFETY: reserve guarantees room for one more byte. No other access
        // changes the Vec before initialization and length publication.
        unsafe {
            self.bytes.as_mut_ptr().add(n).write(byte);
            self.bytes.set_len(n.wrapping_add(1));
        }
    }
    #[inline(always)]
    fn key(&mut self, key: &'static str) {
        if self.named {
            assert!(key.len() < 32);
            self.bytes.extend_from_slice(&[0xa0 | key.len() as u8]);
            self.bytes.extend_from_slice(key.as_bytes());
        }
    }
}
struct Tagged<'a> {
    ty: &'static str,
    variant: &'static str,
    key: &'static str,
    value: &'static str,
    delegate: &'a mut Output,
}
struct Asset(u32);
struct Leverage(NonZeroU32);
struct Amount(i64);
impl Amount {
    fn number(&self) -> i64 {
        self.0
    }
}
impl Leverage {
    fn number(&self) -> u64 {
        self.0.get() as u64
    }
}
struct UpdateUserLeverage {
    asset: Asset,
    is_cross: bool,
    leverage: Leverage,
}
struct UpdateIsolatedMargin {
    asset: Asset,
    is_buy: bool,
    ntli: Amount,
}
macro_rules! arm {
    ($t:ident,$name:literal,$flag:ident,$flagname:literal,$field:ident,$writer:ident) => {
        impl $t {
            #[inline(never)]
            fn encode(&self, t: Tagged) -> Result<(), Error> {
                use rmp::encode::*;
                let w = t.delegate;
                if w.named {
                    w.bytes.extend_from_slice(&[0x84]);
                } else {
                    w.bytes.extend_from_slice(&[0x94]);
                }
                let value = t.value;
                if w.map_key() {
                    write_str(&mut w.bytes, t.key)?;
                }
                write_str(&mut w.bytes, value)?;
                if w.map_key() {
                    w.bytes.extend_from_slice(&[0xa5]);
                    w.bytes.extend_from_slice(b"asset");
                }
                write_uint(&mut w.bytes, self.asset.0 as u64)?;
                let flag = self.$flag;
                w.key($flagname);
                w.boolean(flag);
                w.key(stringify!($field));
                $writer(&mut w.bytes, self.$field.number())?;
                Ok(())
            }
            fn wrap(&self, d: &mut Output) -> Result<(), Error> {
                self.encode(Tagged {
                    ty: "Action",
                    variant: stringify!($t),
                    key: "type",
                    value: $name,
                    delegate: d,
                })
            }
        }
    };
}
arm!(
    UpdateUserLeverage,
    "updateLeverage",
    is_cross,
    "isCross",
    leverage,
    write_uint
);
arm!(
    UpdateIsolatedMargin,
    "updateIsolatedMargin",
    is_buy,
    "isBuy",
    ntli,
    write_sint
);
#[inline(never)]
fn marker(m: rmp::Marker) -> u8 {
    m.to_u8()
}
// Keep the two encoders and unspecialized library entry points observable.
fn main() {
    black_box(UpdateUserLeverage::encode as fn(&_, Tagged<'_>) -> _);
    black_box(UpdateIsolatedMargin::encode as fn(&_, Tagged<'_>) -> _);
    black_box(marker as fn(_) -> _);
    black_box(UpdateUserLeverage::wrap as fn(&_, &mut _) -> _);
    black_box(UpdateIsolatedMargin::wrap as fn(&_, &mut _) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
    {
        black_box(rmp::encode::write_uint::<Vec<u8>> as fn(&mut _, _) -> _);
        black_box(rmp::encode::write_sint::<Vec<u8>> as fn(&mut _, _) -> _);
        black_box(rmp::encode::write_str::<Vec<u8>> as fn(&mut _, &_) -> _);
    }
}
