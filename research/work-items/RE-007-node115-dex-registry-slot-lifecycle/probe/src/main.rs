//! Clean-room rebuild of node #115 dex-registry Slot lifecycle & deployer-availability FDEs (issue #3920, MIT):
//! - 0x38b3f90 (1,462 B): Slot::register_asset
//! - 0x38b4550 (429 B):   Slot::commit
//! - 0x38b4bf0 (184 B):   Slot::new
//! - 0x446b170 (373 B):   Clearinghouses::check_deployer_available ("can deploy at most one DEX")
//! Plus directly-called drop glue helpers:
//! - 0x38fbea0 (113 B):   core::ptr::drop_in_place::<Slot>
//! - 0x38fd270 (66 B):    core::ptr::drop_in_place::<NewCh>
#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::sync::LazyLock;
use support::*;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

static LAZY_CFG: LazyLock<[u64; 3]> = LazyLock::new(init_lazy);

#[inline(never)]
fn init_lazy() -> [u64; 3] {
    if std::hint::black_box(0usize) == 1 {
        panic!();
    }
    [1, 2, 3]
}

pub enum SlotInner {
    New(Box<NewCh>),
    Existing(usize),
}

pub struct Slot<'a> {
    pub reg: &'a mut Reg<'a>,
    pub inner: SlotInner,
}

#[inline(never)]
fn validate(ch: &Ch, arg: &RegArg, meta: &Meta, main_ch: &Ch) -> Result<(u64, u64), L1Error> {
    if std::hint::black_box((ch as *const _, arg as *const _, meta as *const _, main_ch as *const _)).0 as usize == 3 {
        return Err(L1Error::Small(1, 2));
    }
    if arg.tail == 7 {
        panic!();
    }
    Ok((arg.tail, 1))
}

#[inline(never)]
fn register(ch: &mut Ch, rdx: u64, arg: RegArg, r8: u64, r9: u64) -> Result<(usize, u64), L1Error> {
    if std::hint::black_box((ch as *mut _, rdx, &arg as *const _, r8, r9)).1 == 3 {
        return Err(L1Error::Small(1, 2));
    }
    if rdx == 7 {
        panic!();
    }
    Ok((arg.s1.len(), r9))
}

#[inline(never)]
fn push_asset(pd: &mut Pd, asset: usize, meta: u64) {
    if std::hint::black_box((pd as *mut _, asset, meta)).1 == 7 {
        panic!();
    }
}

#[inline(never)]
fn build_set(input: &SetInput<'_>) -> AssetSet {
    if std::hint::black_box(input as *const _ as usize) == 7 {
        panic!();
    }
    AssetSet {
        w: [*input.asset as u64, input.xy[0], input.xy[1], 0],
    }
}

#[inline(never)]
pub fn dexreg_slot_register<'a>(
    mut slot: Slot<'a>,
    rdx: u64,
    arg: RegArg,
    flag: bool,
    meta: &Meta,
) -> Result<Slot<'a>, L1Error> {
    let _ = LazyLock::force(&LAZY_CFG);
    let main_ch = slot.reg.chs.v.get(0).ok_or(L1Error::UnknownPdi).unwrap();
    let ch_ref: &Ch = match &slot.inner {
        SlotInner::Existing(pdi) => slot.reg.chs.v.get(*pdi).ok_or(L1Error::UnknownPdi).unwrap(),
        SlotInner::New(b) => &b.ch,
    };
    let (r8, r9) = validate(ch_ref, &arg, meta, main_ch)?;
    let (ch_mut, pd_mut): (&mut Ch, &mut Pd) = match &mut slot.inner {
        SlotInner::Existing(pdi) => {
            let ch = slot.reg.chs.v.get_mut(*pdi).ok_or(L1Error::UnknownPdi).unwrap();
            let pd = slot.reg.pds.v.get_mut(*pdi).ok_or(L1Error::UnknownPdi).unwrap();
            (ch, pd)
        }
        SlotInner::New(b) => (&mut b.ch, &mut b.pd),
    };
    let (asset, asset_meta) = register(ch_mut, rdx, arg, r8, r9)?;
    push_asset(pd_mut, asset, asset_meta);
    if flag {
        support::apply_config(
            &mut ch_mut.f1a0,
            ConfigPatch {
                e: None,
                a: None,
                b: None,
                c: None,
                d: None,
            },
            build_set(&SetInput {
                xy: [0, 0],
                asset: &asset,
            }),
        );
    }
    Ok(slot)
}

#[inline(never)]
pub fn dexreg_slot_commit<'a>(slot: Slot<'a>) -> Result<usize, L1Error> {
    let Slot { reg, inner } = slot;
    let pdi = match inner {
        SlotInner::New(b) => {
            let NewCh { pd, ch } = *b;
            let pdi = ch.pdi;
            if pdi != reg.chs.v.len() {
                return Err(L1Error::PdiMismatch);
            }
            reg.chs.v.push(ch);
            reg.pds.v.push(pd);
            pdi
        }
        SlotInner::Existing(pdi) => pdi,
    };
    Ok(pdi)
}

#[inline(never)]
pub fn dexreg_slot_new<'a>(ch: Ch, pd: Pd, reg: &'a mut Reg<'a>) -> Slot<'a> {
    Slot {
        reg,
        inner: SlotInner::New(Box::new(NewCh { pd, ch })),
    }
}

#[inline(never)]
pub fn dexreg_check_deployer(chs: &Chs, deployer: &User) -> Result<(), L1Error> {
    if chs.v.iter().any(|ch| {
        (match &ch.meta {
            MainOrHip3::Main => None,
            MainOrHip3::Hip3(hip3) if hip3.disabled_state == 3 => None,
            MainOrHip3::Hip3(hip3) => Some(hip3.schema.deployer),
        }) == Some(*deployer)
    }) {
        let _ = LazyLock::force(&LAZY_CFG);
        return Err(L1Error::Custom("can deploy at most one DEX".to_string()));
    }
    Ok(())
}

#[inline(never)]
pub fn retire_newch(x: NewCh) {
    std::hint::black_box(&x);
}
#[inline(never)]
pub fn retire_pd(p: Pd) {
    std::hint::black_box(&p);
}
#[inline(never)]
pub fn retire_ch(c: Ch) {
    std::hint::black_box(&c);
}
#[inline(never)]
pub fn retire_arg(a: RegArg) {
    std::hint::black_box(&a);
}
#[inline(never)]
pub fn retire_slot(s: Slot<'_>) {
    std::hint::black_box(&s);
}

fn main() {
    let fg: fn(&mut Chs, Ch, &mut Pds, Pd) = std::hint::black_box(support::grow_helpers);
    std::hint::black_box(fg);
    let e: fn(NewCh) = std::hint::black_box(retire_newch);
    e(std::hint::black_box(None::<NewCh>).unwrap());
    let fc: for<'a> fn(Slot<'a>) -> Result<usize, L1Error> = std::hint::black_box(dexreg_slot_commit);
    std::mem::forget(std::hint::black_box(fc(std::hint::black_box(None::<Slot>).unwrap())));
    let fnw: for<'a> fn(Ch, Pd, &'a mut Reg<'a>) -> Slot<'a> = std::hint::black_box(dexreg_slot_new);
    std::mem::forget(std::hint::black_box(fnw(
        std::hint::black_box(None::<Ch>).unwrap(),
        std::hint::black_box(None::<Pd>).unwrap(),
        std::hint::black_box(None::<&mut Reg>).unwrap(),
    )));
    let fcd: fn(&Chs, &User) -> Result<(), L1Error> = std::hint::black_box(dexreg_check_deployer);
    std::mem::forget(std::hint::black_box(fcd(
        std::hint::black_box(None::<&Chs>).unwrap(),
        std::hint::black_box(None::<&User>).unwrap(),
    )));
    let a: fn(Pd) = std::hint::black_box(retire_pd);
    a(std::hint::black_box(None::<Pd>).unwrap());
    let b: fn(Ch) = std::hint::black_box(retire_ch);
    b(std::hint::black_box(None::<Ch>).unwrap());
    let c: fn(RegArg) = std::hint::black_box(retire_arg);
    c(std::hint::black_box(None::<RegArg>).unwrap());
    let d: fn(Slot<'_>) = std::hint::black_box(retire_slot);
    d(std::hint::black_box(None::<Slot<'_>>).unwrap());
    let s: Slot = std::hint::black_box(None::<Slot>).unwrap();
    let f: for<'a, 'b> fn(Slot<'a>, u64, RegArg, bool, &'b Meta) -> Result<Slot<'a>, L1Error> =
        std::hint::black_box(dexreg_slot_register);
    let m = Meta { a: 0, b: 0 };
    std::mem::forget(std::hint::black_box(f(
        s,
        0,
        std::hint::black_box(None::<RegArg>).unwrap(),
        false,
        &m,
    )));
}
