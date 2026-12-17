//! RE-006 Wave 1: independent clean-room Rust 1.95.0 reconstructions of 21 node #115 orderbook FDEs (4,809 B).

use core::hint::black_box;

pub mod book_58ec480 {
    use core::hint::black_box;

    #[repr(C)]
    pub struct IndexEntry {
        pub a: u64,
        pub b: u64,
        pub slab_idx: usize,
    }

    #[repr(C)]
    pub struct SlabSlot {
        pub tag: u32,
        pub _pad0: [u8; 0xe4],
        pub field_e8: u64,
        pub _pad1: [u8; 0x20],
    }
    const _: [(); 0x110] = [(); size_of::<SlabSlot>()];

    #[repr(C)]
    pub struct Book {
        pub cap: usize,
        pub ptr: *mut IndexEntry,
        pub len: usize,
        pub _pad: [u8; 0x70],
        pub slab_ptr: *mut SlabSlot,
        pub slab_len: usize,
    }

    #[inline(never)]
    fn ext_btree_lookup(book: &Book, key: u64) -> Option<usize> {
        black_box(if black_box(book as *const Book as usize ^ key as usize) == 0 {
            Some(black_box(0usize))
        } else {
            None
        })
    }

    #[inline(never)]
    pub fn set_field_t58ec480(book: &mut Book, key: u64, val: u64) {
        let Some(idx) = ext_btree_lookup(book, key) else {
            return;
        };
        let slice = unsafe { core::slice::from_raw_parts(book.ptr, book.len) };
        let slab_idx = slice[idx].slab_idx;
        if slab_idx < book.slab_len {
            let slot = unsafe { &mut *book.slab_ptr.add(slab_idx) };
            if slot.tag != 2 {
                slot.field_e8 = val;
            }
        }
    }
}

#[repr(u8)]
pub enum RmpRes<T> {
    E0(u64, u64) = 0,
    E1(u64, u64) = 1,
    E2(u64, u64) = 2,
    E3(u64, u64) = 3,
    E4(u64, u64) = 4,
    E5(u64, u64) = 5,
    E6(u64, u64) = 6,
    E7(u64, u64) = 7,
    E8(u64, u64) = 8,
    Ok(T) = 9,
}

#[repr(u8)]
pub enum JsonRes<T> {
    Ok(T) = 0,
    Err(u64, u64) = 1,
}

pub mod vis_ntls {
    #[repr(u8)]
    pub enum Field { Ntls = 0, Szs = 1, Position = 2, Px = 3, Leverage = 4, Ignore = 5 }

    #[inline(always)]
    pub fn classify(v: &str) -> Field {
        match v {
            "ntls" | "n" => Field::Ntls,
            "szs" | "s" => Field::Szs,
            "position" | "P" => Field::Position,
            "px" | "p" => Field::Px,
            "leverage" | "l" => Field::Leverage,
            _ => Field::Ignore,
        }
    }
}

pub mod vis_meta {
    #[repr(u8)]
    pub enum Field { LastUpdateTime = 0, Category = 1, Description = 2, DisplayName = 3, Keywords = 4, Ignore = 5 }

    #[inline(always)]
    pub fn classify(v: &str) -> Field {
        match v {
            "last_update_time" | "l" => Field::LastUpdateTime,
            "category" | "c" => Field::Category,
            "description" | "d" => Field::Description,
            "display_name" | "n" => Field::DisplayName,
            "keywords" | "k" => Field::Keywords,
            _ => Field::Ignore,
        }
    }
}

pub mod vis_twap {
    #[repr(u8)]
    pub enum Field { Asset = 0, IsBuy = 1, Sz = 2, ReduceOnly = 3, Minutes = 4, Randomize = 5, Ignore = 6 }

    #[inline(always)]
    pub fn classify(v: &str) -> Field {
        match v {
            "asset" | "a" => Field::Asset,
            "isBuy" | "b" => Field::IsBuy,
            "sz" | "s" => Field::Sz,
            "reduceOnly" | "r" => Field::ReduceOnly,
            "minutes" | "m" => Field::Minutes,
            "randomize" | "t" => Field::Randomize,
            _ => Field::Ignore,
        }
    }
}

pub mod vis_order {
    #[repr(u8)]
    pub enum Field { Asset = 0, IsBuy = 1, LimitPx = 2, Sz = 3, ReduceOnly = 4, OrderType = 5, Cloid = 6, Ignore = 7 }

    #[inline(always)]
    pub fn classify(v: &str) -> Field {
        match v {
            "asset" | "a" => Field::Asset,
            "isBuy" | "b" => Field::IsBuy,
            "limitPx" | "p" => Field::LimitPx,
            "sz" | "s" => Field::Sz,
            "reduceOnly" | "r" => Field::ReduceOnly,
            "orderType" | "t" => Field::OrderType,
            "cloid" | "c" => Field::Cloid,
            _ => Field::Ignore,
        }
    }
}

pub mod m_5176860 {
    use super::{RmpRes, vis_ntls};
    #[inline(never)]
    pub fn visit_t5176860(v: &str) -> RmpRes<vis_ntls::Field> {
        RmpRes::Ok(vis_ntls::classify(v))
    }
}
pub mod m_2d14c00 {
    use super::{RmpRes, vis_ntls};
    #[inline(never)]
    pub fn visit_t2d14c00(v: &str) -> RmpRes<vis_ntls::Field> {
        RmpRes::Ok(vis_ntls::classify(v))
    }
}
pub mod m_2d14cc0 {
    use super::{JsonRes, vis_ntls};
    #[inline(never)]
    pub fn visit_t2d14cc0(v: &str) -> JsonRes<vis_ntls::Field> {
        JsonRes::Ok(vis_ntls::classify(v))
    }
}
pub mod m_4460a80 {
    use super::{JsonRes, vis_ntls};
    #[inline(never)]
    pub fn visit_t4460a80(v: &str) -> JsonRes<vis_ntls::Field> {
        JsonRes::Ok(vis_ntls::classify(v))
    }
}
pub mod m_4460b40 {
    use super::{RmpRes, vis_ntls};
    #[inline(never)]
    pub fn visit_t4460b40(v: &str) -> RmpRes<vis_ntls::Field> {
        RmpRes::Ok(vis_ntls::classify(v))
    }
}
pub mod m_5171350 {
    use super::{RmpRes, vis_meta};
    #[inline(never)]
    pub fn visit_t5171350(v: &str) -> RmpRes<vis_meta::Field> {
        RmpRes::Ok(vis_meta::classify(v))
    }
}
pub mod m_2742350 {
    use super::{RmpRes, vis_meta};
    #[inline(never)]
    pub fn visit_t2742350(v: &str) -> RmpRes<vis_meta::Field> {
        RmpRes::Ok(vis_meta::classify(v))
    }
}
pub mod m_2742440 {
    use super::{JsonRes, vis_meta};
    #[inline(never)]
    pub fn visit_t2742440(v: &str) -> JsonRes<vis_meta::Field> {
        JsonRes::Ok(vis_meta::classify(v))
    }
}
pub mod m_3bcfc50 {
    use super::{JsonRes, vis_meta};
    #[inline(never)]
    pub fn visit_t3bcfc50(v: &str) -> JsonRes<vis_meta::Field> {
        JsonRes::Ok(vis_meta::classify(v))
    }
}
pub mod m_3bcfd40 {
    use super::{RmpRes, vis_meta};
    #[inline(never)]
    pub fn visit_t3bcfd40(v: &str) -> RmpRes<vis_meta::Field> {
        RmpRes::Ok(vis_meta::classify(v))
    }
}
pub mod m_5171440 {
    use super::{RmpRes, vis_twap};
    #[inline(never)]
    pub fn visit_t5171440(v: &str) -> RmpRes<vis_twap::Field> {
        RmpRes::Ok(vis_twap::classify(v))
    }
}
pub mod m_2868b80 {
    use super::{RmpRes, vis_twap};
    #[inline(never)]
    pub fn visit_t2868b80(v: &str) -> RmpRes<vis_twap::Field> {
        RmpRes::Ok(vis_twap::classify(v))
    }
}
pub mod m_2868c80 {
    use super::{JsonRes, vis_twap};
    #[inline(never)]
    pub fn visit_t2868c80(v: &str) -> JsonRes<vis_twap::Field> {
        JsonRes::Ok(vis_twap::classify(v))
    }
}
pub mod m_3bcfe30 {
    use super::{JsonRes, vis_twap};
    #[inline(never)]
    pub fn visit_t3bcfe30(v: &str) -> JsonRes<vis_twap::Field> {
        JsonRes::Ok(vis_twap::classify(v))
    }
}
pub mod m_3bcff30 {
    use super::{RmpRes, vis_twap};
    #[inline(never)]
    pub fn visit_t3bcff30(v: &str) -> RmpRes<vis_twap::Field> {
        RmpRes::Ok(vis_twap::classify(v))
    }
}
pub mod m_5171cc0 {
    use super::{RmpRes, vis_order};
    #[inline(never)]
    pub fn visit_t5171cc0(v: &str) -> RmpRes<vis_order::Field> {
        RmpRes::Ok(vis_order::classify(v))
    }
}
pub mod m_28694e0 {
    use super::{JsonRes, vis_order};
    #[inline(never)]
    pub fn visit_t28694e0(v: &str) -> JsonRes<vis_order::Field> {
        JsonRes::Ok(vis_order::classify(v))
    }
}
pub mod m_2869600 {
    use super::{RmpRes, vis_order};
    #[inline(never)]
    pub fn visit_t2869600(v: &str) -> RmpRes<vis_order::Field> {
        RmpRes::Ok(vis_order::classify(v))
    }
}
pub mod m_3bd0ff0 {
    use super::{RmpRes, vis_order};
    #[inline(never)]
    pub fn visit_t3bd0ff0(v: &str) -> RmpRes<vis_order::Field> {
        RmpRes::Ok(vis_order::classify(v))
    }
}
pub mod m_3bd1110 {
    use super::{JsonRes, vis_order};
    #[inline(never)]
    pub fn visit_t3bd1110(v: &str) -> JsonRes<vis_order::Field> {
        JsonRes::Ok(vis_order::classify(v))
    }
}

pub fn keep() {
    black_box(book_58ec480::set_field_t58ec480 as fn(&mut book_58ec480::Book, u64, u64));
    black_box(m_5176860::visit_t5176860 as fn(&str) -> RmpRes<vis_ntls::Field>);
    black_box(m_2d14c00::visit_t2d14c00 as fn(&str) -> RmpRes<vis_ntls::Field>);
    black_box(m_2d14cc0::visit_t2d14cc0 as fn(&str) -> JsonRes<vis_ntls::Field>);
    black_box(m_4460a80::visit_t4460a80 as fn(&str) -> JsonRes<vis_ntls::Field>);
    black_box(m_4460b40::visit_t4460b40 as fn(&str) -> RmpRes<vis_ntls::Field>);
    black_box(m_5171350::visit_t5171350 as fn(&str) -> RmpRes<vis_meta::Field>);
    black_box(m_2742350::visit_t2742350 as fn(&str) -> RmpRes<vis_meta::Field>);
    black_box(m_2742440::visit_t2742440 as fn(&str) -> JsonRes<vis_meta::Field>);
    black_box(m_3bcfc50::visit_t3bcfc50 as fn(&str) -> JsonRes<vis_meta::Field>);
    black_box(m_3bcfd40::visit_t3bcfd40 as fn(&str) -> RmpRes<vis_meta::Field>);
    black_box(m_5171440::visit_t5171440 as fn(&str) -> RmpRes<vis_twap::Field>);
    black_box(m_2868b80::visit_t2868b80 as fn(&str) -> RmpRes<vis_twap::Field>);
    black_box(m_2868c80::visit_t2868c80 as fn(&str) -> JsonRes<vis_twap::Field>);
    black_box(m_3bcfe30::visit_t3bcfe30 as fn(&str) -> JsonRes<vis_twap::Field>);
    black_box(m_3bcff30::visit_t3bcff30 as fn(&str) -> RmpRes<vis_twap::Field>);
    black_box(m_5171cc0::visit_t5171cc0 as fn(&str) -> RmpRes<vis_order::Field>);
    black_box(m_28694e0::visit_t28694e0 as fn(&str) -> JsonRes<vis_order::Field>);
    black_box(m_2869600::visit_t2869600 as fn(&str) -> RmpRes<vis_order::Field>);
    black_box(m_3bd0ff0::visit_t3bd0ff0 as fn(&str) -> RmpRes<vis_order::Field>);
    black_box(m_3bd1110::visit_t3bd1110 as fn(&str) -> JsonRes<vis_order::Field>);
}
