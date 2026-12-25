//! Clean-room Rust reconstruction for 4 node #115 EVM functions (RE-011 agy-evm-b1).
#![forbid(unsafe_code)]
use bytes::Bytes;
use std::hint::black_box;
use std::io;
use std::num::NonZeroU64;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

// 1. 0x38d2790 (232 B): local_mark_px — collect BBO prices via SideMap, append last_trade_px, take median or fallback.
#[repr(u8)]
#[derive(Copy, Clone)]
pub enum Side {
    Bid = 0,
    Ask = 1,
}

#[derive(Copy, Clone)]
pub struct SideMap<T>(pub [T; 2]);

impl<T> IntoIterator for SideMap<T> {
    type Item = (Side, T);
    type IntoIter = std::array::IntoIter<(Side, T), 2>;
    fn into_iter(self) -> Self::IntoIter {
        let [bid, ask] = self.0;
        [(Side::Bid, bid), (Side::Ask, ask)].into_iter()
    }
}

#[repr(C)]
pub struct Book {
    pub pad0: [u8; 0xa8],
    pub sides: [u8; 0x60],
    pub last_trade_px: NonZeroU64,
}

#[inline(never)]
fn bbo(sides: &[u8; 0x60], book: &Book) -> SideMap<Option<NonZeroU64>> {
    black_box((sides, book));
    black_box(SideMap([None, None]))
}

#[inline(never)]
fn collect_pxs(iter: std::array::IntoIter<(Side, Option<NonZeroU64>), 2>) -> Vec<NonZeroU64> {
    iter.filter_map(|(_, px)| px).collect()
}

#[inline(never)]
fn median_px(pxs: &[NonZeroU64]) -> Option<NonZeroU64> {
    black_box(pxs);
    black_box(None)
}

#[inline(never)]
pub fn local_mark_px(book: &Book) -> NonZeroU64 {
    let bbo_val = bbo(&book.sides, book);
    let mut pxs: Vec<NonZeroU64> = collect_pxs(bbo_val.into_iter());
    let last = book.last_trade_px;
    pxs.push(last);
    median_px(&pxs).unwrap_or(last)
}

// 2. 0x5adf700 (428 B): revm-inspector log hook (z_vendor/revm-inspector/src/handler.rs:296:51).
pub struct LogData {
    pub topics: Vec<[u8; 32]>,
    pub data: Bytes,
}

impl Clone for LogData {
    #[inline]
    fn clone(&self) -> Self {
        Self {
            topics: self.topics.as_slice().to_vec(),
            data: self.data.clone(),
        }
    }
}

pub struct Log {
    pub address: [u8; 20],
    pub data: LogData,
}

impl Clone for Log {
    #[inline]
    fn clone(&self) -> Self {
        Self {
            address: self.address,
            data: self.data.clone(),
        }
    }
}

#[repr(C)]
pub struct Interp {
    pub pad: [u8; 0x110],
    pub result: u8,
}

#[repr(C)]
pub struct Ctx {
    pub pad: [u8; 0x270],
    pub logs: Vec<Log>,
}

#[inline(never)]
pub fn inspector_log_hook(interp: &Interp, ctx: &Ctx) {
    if interp.result.wrapping_sub(1) < 0x37 {
        return;
    }
    let log = ctx.logs.last().unwrap().clone();
    drop(log);
}

// 3 & 4. 0x3033dc0 (273 B) & 0x3033ee0 (257 B): drop_in_place for Result<TxEip1559Wire/TxEip2930Wire, RmpError>.
pub enum RmpError {
    InvalidMarkerRead(io::Error),
    InvalidDataRead(io::Error),
    TypeMismatch(u8),
    OutOfRange,
    LengthMismatch(u32),
    Uncategorized(String),
    Syntax(String),
    Utf8Error(usize),
}

pub struct AccessListItem {
    pub address: [u8; 20],
    pub storage_keys: Vec<[u8; 32]>,
}

pub struct TxEip1559Wire {
    pub chain_id: u64,
    pub nonce: u64,
    pub gas_limit: u64,
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
    pub to: Option<[u8; 20]>,
    pub value: [u64; 4],
    pub access_list: Vec<AccessListItem>,
    pub input: Bytes,
}

pub struct TxEip2930Wire {
    pub chain_id: u64,
    pub nonce: u64,
    pub gas_limit: u64,
    pub gas_price: u128,
    pub to: Option<[u8; 20]>,
    pub value: [u64; 4],
    pub access_list: Vec<AccessListItem>,
    pub input: Bytes,
}

const _: () = {
    assert!(core::mem::offset_of!(TxEip1559Wire, input) == 0x20);
    assert!(core::mem::offset_of!(TxEip1559Wire, access_list) == 0x78);
    assert!(core::mem::offset_of!(TxEip2930Wire, input) == 0x20);
    assert!(core::mem::offset_of!(TxEip2930Wire, access_list) == 0x68);
};

fn main() {
    let mut v = Vec::new();
    helper::grow_witness(&mut v, NonZeroU64::new(2).unwrap());
    black_box(v);
    helper::drop_io_err(black_box(io::Error::other("x")));
    black_box(core::ptr::drop_in_place::<io::Error> as unsafe fn(*mut io::Error));
    black_box(local_mark_px as fn(&Book) -> NonZeroU64);
    black_box(inspector_log_hook as fn(&Interp, &Ctx));
    black_box(core::ptr::drop_in_place::<Result<TxEip1559Wire, RmpError>> as unsafe fn(*mut _));
    black_box(core::ptr::drop_in_place::<Result<TxEip2930Wire, RmpError>> as unsafe fn(*mut _));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sidemap_collect_pxs_filters_empty_sides() {
        let p1 = NonZeroU64::new(101).unwrap();
        let p2 = NonZeroU64::new(202).unwrap();
        let got = collect_pxs(SideMap([Some(p1), None]).into_iter());
        assert_eq!(got, vec![p1]);
        let both = collect_pxs(SideMap([Some(p1), Some(p2)]).into_iter());
        assert_eq!(both, vec![p1, p2]);
        let none = collect_pxs(SideMap([None, None]).into_iter());
        assert!(none.is_empty());
    }

    #[test]
    fn inspector_log_hook_guards_return_range_and_clones_last() {
        let empty_ctx = Ctx { pad: [0; 0x270], logs: Vec::new() };
        // result in 1..=0x37 takes early return without touching ctx.logs
        for code in [1u8, 0x10, 0x37] {
            inspector_log_hook(&Interp { pad: [0; 0x110], result: code }, &empty_ctx);
        }
        // result == 0 or >= 0x38 clones last log
        let ctx = Ctx {
            pad: [0; 0x270],
            logs: vec![Log {
                address: [0xabu8; 20],
                data: LogData {
                    topics: vec![[0x11u8; 32]],
                    data: Bytes::from_static(b"hl-evm"),
                },
            }],
        };
        inspector_log_hook(&Interp { pad: [0; 0x110], result: 0 }, &ctx);
        inspector_log_hook(&Interp { pad: [0; 0x110], result: 0x38 }, &ctx);
        assert_eq!(ctx.logs.len(), 1);
    }

    #[test]
    #[should_panic]
    fn inspector_log_hook_panics_on_empty_logs_when_active() {
        let empty_ctx = Ctx { pad: [0; 0x270], logs: Vec::new() };
        inspector_log_hook(&Interp { pad: [0; 0x110], result: 0 }, &empty_ctx);
    }

    #[test]
    fn wire_result_drops_ok_and_all_err_variants() {
        let ok_1559: Result<TxEip1559Wire, RmpError> = Ok(TxEip1559Wire {
            chain_id: 999,
            nonce: 1,
            gas_limit: 21_000,
            max_fee_per_gas: 100,
            max_priority_fee_per_gas: 10,
            to: Some([0x22u8; 20]),
            value: [0; 4],
            access_list: vec![AccessListItem {
                address: [0x33u8; 20],
                storage_keys: vec![[0x44u8; 32]],
            }],
            input: Bytes::from(vec![1u8, 2, 3]),
        });
        drop(ok_1559);

        let ok_2930: Result<TxEip2930Wire, RmpError> = Ok(TxEip2930Wire {
            chain_id: 999,
            nonce: 2,
            gas_limit: 21_000,
            gas_price: 50,
            to: None,
            value: [1, 0, 0, 0],
            access_list: vec![],
            input: Bytes::from_static(b"init"),
        });
        drop(ok_2930);

        for err in [
            RmpError::InvalidMarkerRead(io::Error::other("m")),
            RmpError::InvalidDataRead(io::Error::other("d")),
            RmpError::TypeMismatch(0xc0),
            RmpError::OutOfRange,
            RmpError::LengthMismatch(4),
            RmpError::Uncategorized("u".to_string()),
            RmpError::Syntax("s".to_string()),
            RmpError::Utf8Error(7),
        ] {
            let r: Result<TxEip2930Wire, RmpError> = Err(err);
            drop(r);
        }
    }
}
