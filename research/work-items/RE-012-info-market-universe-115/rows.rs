// SPDX-License-Identifier: MIT
//! Static #115 probe. Market and the two-map projection adapt the RE-004
//! token-enumerate-collect probe. Tier follows the RE-012 margin rows.
//! Only the observed byte offsets are asserted. The tags are hypotheses.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::num::NonZeroU8;
pub struct Market {
    name: String,
    decimals: u8,
    id: u32,
    mode: Mode,
}
#[repr(C)]
pub struct Row {
    markets: Vec<Market>,
    p: [u8; 0x50 - 24],
    dex: u64,
    q: [u8; 0x378 - 0x58],
    config: [u8; 0x4c8 - 0x378],
    delisted: BTreeSet<u64>,
    r: [u8; 0x510 - 0x4e0],
}
pub struct Tier {
    upper: Option<u64>,
    deduct: u64,
    leverage: NonZeroU8,
}
type Tiers = Result<VecDeque<(u64, Tier)>, BTreeMap<u64, Tier>>;
#[repr(C)]
pub struct Table<'a> {
    label: &'a str,
    tiers: &'a Tiers,
    code: u64,
}
#[repr(u8)]
#[derive(Clone, Copy)]
pub enum Mode {
    A,
    B,
    C,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Settings {
    rate: MaybeUninit<f64>,
    tag: Option<Mode>,
    p: [MaybeUninit<u8>; 7],
    v: MaybeUninit<u32>,
    payload: MaybeUninit<[u32; 2]>,
    last: MaybeUninit<u32>,
}
use std::mem::MaybeUninit;
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Extra {
    v: u32,
    p: MaybeUninit<[u32; 2]>,
}
pub struct Item {
    name: String,
    decimals: u8,
    leverage: NonZeroU8,
    id: u32,
    isolated: bool,
    delisted: bool,
    mode: Mode,
    tag: Mode,
    extra: Extra,
    rate: Option<f64>,
}
extern "Rust" {
    fn table(row: &Row, id: u32) -> Table<'_>;
    fn settings(config: &[u8; 0x4c8 - 0x378], asset: u64) -> Settings;
}
#[inline(never)]
unsafe fn item(asset: u64, m: Market, row: &Row) -> Item {
    let Market {
        decimals,
        name,
        id,
        mode,
    } = m;
    let t = table(row, id);
    let leverage = match t.tiers {
        Ok(d) => d.front().map(|(_, v)| v),
        Err(b) => b.first_key_value().map(|(_, v)| v),
    }
    .map_or(NonZeroU8::new(3).unwrap(), |v| v.leverage);
    let delisted = row.delisted.contains(&asset);
    let r = settings(&row.config, asset);
    let rate = r.tag.map(|_| r.rate.assume_init());
    let extra = Extra {
        v: r.tag.map_or(0, |_| r.v.assume_init()),
        p: r.payload,
    };
    Item {
        decimals,
        name,
        leverage,
        id,
        isolated: !matches!(mode, Mode::A),
        delisted,
        mode,
        tag: r.tag.unwrap_or(Mode::B),
        extra,
        rate,
    }
}
#[inline(never)]
/// # Safety
/// Both external calls must honor these layouts and lifetimes. A present
/// settings tag must imply initialized rate and v. No implementation is
/// linked in this comparison. The payload can remain uninitialized.
#[no_mangle]
pub unsafe fn universe(row: &Row, ctx: &Row) -> Vec<Item> {
    row.markets
        .iter()
        .enumerate()
        .map(|(i, m)| (row.dex * 10000 + i as u64, m))
        .map(|(asset, m)| {
            item(
                asset,
                Market {
                    decimals: m.decimals,
                    name: m.name.clone(),
                    id: m.id,
                    mode: m.mode,
                },
                ctx,
            )
        })
        .collect()
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Market>() == 32 && offset_of!(Market, id) == 24);
    assert!(offset_of!(Market, mode) == 28 && offset_of!(Market, decimals) == 29);
    assert!(size_of::<Row>() == 0x510 && offset_of!(Row, dex) == 0x50);
    assert!(offset_of!(Row, config) == 0x378 && offset_of!(Row, delisted) == 0x4c8);
    assert!(size_of::<Tier>() == 32 && offset_of!(Tier, leverage) == 24);
    assert!(size_of::<Table>() == 32 && offset_of!(Table, tiers) == 16);
    assert!(size_of::<Settings>() == 32 && offset_of!(Settings, tag) == 8);
    assert!(offset_of!(Settings, v) == 16 && offset_of!(Settings, payload) == 20);
    assert!(size_of::<Item>() == 64 && offset_of!(Item, rate) == 0);
    assert!(offset_of!(Item, name) == 16 && offset_of!(Item, id) == 40);
    assert!(offset_of!(Item, extra) == 44 && offset_of!(Item, isolated) == 56);
    assert!(offset_of!(Item, delisted) == 57 && offset_of!(Item, mode) == 58);
    assert!(
        offset_of!(Item, tag) == 59
            && offset_of!(Item, leverage) == 60
            && offset_of!(Item, decimals) == 61
    );
};
