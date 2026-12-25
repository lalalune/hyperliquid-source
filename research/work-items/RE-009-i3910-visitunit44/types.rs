// MIT. Typed caller probe for checkpoint visitors. No representation attributes.
#![allow(dead_code)]
mod groups {
    include!("groups.rs");
}
use groups::{Error, Node, Visit, group};
use std::marker::PhantomData;
use std::mem::{align_of, offset_of, size_of};
use std::num::{NonZeroI32, NonZeroU64};

type Status = Result<(), Error>;

pub struct Usdc;
pub struct Plain;
pub struct Quantity<W, Unit> {
    amount: W,
    unit: PhantomData<Unit>,
}
type UsdcNtl = Quantity<u64, Usdc>;
type UsdcNtli = Quantity<i64, Usdc>;
type Ntl = Quantity<u64, Plain>;
type Ntli = Quantity<i64, Plain>;
pub struct Spot(usize);
pub struct Seconds(f64);
pub enum Mode { Enabled, Exit, Disabled }
pub struct Date(NonZeroI32, u32, u32);
pub enum Disabled { Na, User, Validator, Other }
pub struct Hip3State {
    last_settlement_time: Date,
    deploy_time: Date,
    n_reserve_deployments_used: usize,
    disabled_state: Disabled,
    m: bool,
}
pub struct Ema {
    num: f64,
    denom: f64,
    decay_duration: Seconds,
    last_sample_time: Option<Date>,
    n_samples: usize,
}

pub struct ParentVaultState {
    mptc: UsdcNtl,
    ptc: UsdcNtl,
}
pub struct ReserveAccumulator {
    spot: Spot,
    order_ntl: Ntl,
    max_px: f64,
    ema: Ema,
}
pub struct Hip3Limits {
    total_oi_cap2: u64,
    oi_sz_cap_per_perp: u64,
    max_transfer_ntl2: u64,
    max_under_initial_margin_transfer_ntl2: u64,
    daily_px_range: NonZeroU64,
    max_n_users_with_positions: usize,
}
pub struct Hip3BackstopLiquidatorParams {
    m: Mode,
    half_life: Option<Seconds>,
    max_slippage: f64,
    max_n_depositors: usize,
}

// Keep leaf implementations outside this caller model.
unsafe extern "Rust" {
    safe fn new_leaf() -> Node;
    safe fn new_group(n: usize) -> Node;
    safe fn write_word(v: *const (), out: &mut Node) -> Status;
    safe fn write_float(v: *const (), out: &mut Node) -> Status;
    safe fn write_nonzero(v: *const (), out: &mut Node) -> Status;
    safe fn write_bool(v: *const (), out: &mut Node) -> Status;
    safe fn write_date(v: *const (), out: &mut Node) -> Status;
    safe fn write_mode(v: *const (), out: &mut Node) -> Status;
    safe fn write_option(v: *const (), out: &mut Node) -> Status;
    safe fn write_ema(v: *const (), out: &mut Node) -> Status;
}

macro_rules! opaque {
    ($ty:ty, $handler:ident) => {
        impl Visit for $ty {
            fn visit(&self, out: &mut Node) -> Status {
                $handler(std::ptr::from_ref(self).cast(), out)
            }
            fn children(&self) -> Node { new_leaf() }
        }
    };
}
opaque!(u64, write_word);
opaque!(i64, write_word);
opaque!(usize, write_word);
opaque!(Spot, write_word);
opaque!(f64, write_float);
opaque!(NonZeroU64, write_nonzero);
opaque!(Mode, write_mode);
opaque!(Date, write_date);
opaque!(Disabled, write_mode);
opaque!(bool, write_bool);
opaque!(Option<Seconds>, write_option);
opaque!(Ema, write_ema);

impl<T> Visit for PhantomData<T> {
    fn visit(&self, buf: &mut Node) -> Status {
        if matches!(buf, Node::Leaf(_)) { Ok(()) } else { Err(Error::Unseen0) }
    }
    fn children(&self) -> Node { new_leaf() }
}

impl<W: Visit, U> Visit for Quantity<W, U> {
    #[inline(never)]
    fn visit(&self, out: &mut Node) -> Status {
        group(out, [&[&self.amount], &[&self.unit]])
    }
    fn children(&self) -> Node { new_group(2) }
}

macro_rules! table {
    ($name:ident, $ty:ty) => {
        #[unsafe(no_mangle)]
        pub fn $name(v: &$ty) -> &dyn Visit { v }
    };
}
table!(unit_float, f64);

macro_rules! visitor {
    ($name:ident, $layout:ident, $ty:ty, $($column:ident),+) => {
        #[unsafe(no_mangle)]
        pub fn $name(v: &$ty, out: &mut Node) -> Status {
            group(out, [$(&[&v.$column as &dyn Visit]),+])
        }
        #[unsafe(no_mangle)]
        pub static $layout: &[usize] = &[
            size_of::<$ty>(), align_of::<$ty>(), $(offset_of!($ty, $column)),+
        ];
    };
}
// Compile the unit/quantity and Hip3 families separately. This lets each
// use its own physical scalar vtables, as in the disjoint sibling callers.
#[cfg(not(hip))]
mod quantities {
    use super::*;
    table!(unit_signed, i64);
    table!(unit_unsigned, u64);
    table!(unit_spot, Spot);
    table!(unit_ema, Ema);
    table!(unit_ntl, Ntl);
    table!(unit_ntli, Ntli);
    table!(unit_usdc_ntl, UsdcNtl);
    table!(unit_usdc_ntli, UsdcNtli);
    table!(unit_plain_tag, PhantomData<Plain>);
    table!(unit_usdc_tag, PhantomData<Usdc>);

    visitor!(parent, PVS, ParentVaultState, mptc, ptc);
    visitor!(reserve, RESERVE, ReserveAccumulator, spot, order_ntl, max_px, ema);
}

#[cfg(hip)]
mod risk {
    use super::*;
    table!(unit_unsigned, u64);
    table!(unit_count, usize);
    table!(unit_nonzero, NonZeroU64);
    table!(unit_mode, Mode);
    table!(unit_option, Option<Seconds>);
    table!(unit_date, Date);
    table!(unit_disabled, Disabled);
    table!(unit_bool, bool);

    visitor!(limits, LIMITS, Hip3Limits, total_oi_cap2, oi_sz_cap_per_perp, max_transfer_ntl2,
        max_under_initial_margin_transfer_ntl2, daily_px_range, max_n_users_with_positions);
    visitor!(backstop, HIL, Hip3BackstopLiquidatorParams, m, half_life, max_slippage, max_n_depositors);
    visitor!(state, STATE, Hip3State, last_settlement_time, deploy_time,
        n_reserve_deployments_used, disabled_state, m);
}

fn main() {
    #[cfg(hip)]
    std::hint::black_box([risk::limits as *const (), risk::backstop as *const (), risk::state as *const ()]);
    #[cfg(not(hip))]
    std::hint::black_box([quantities::parent as *const (), quantities::reserve as *const ()]);
}
