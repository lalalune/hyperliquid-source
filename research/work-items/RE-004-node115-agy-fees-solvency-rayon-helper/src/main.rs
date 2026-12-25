use hl_base::{finite_clamp, report_overflow, LimitedDisplay};
use rayon::prelude::*;
use std::alloc::{GlobalAlloc, Layout};

unsafe extern "C" {
    fn sdallocx(ptr: *mut u8, size: usize, flags: i32);
    fn malloc(size: usize) -> *mut u8;
}
struct Alloc;
unsafe impl GlobalAlloc for Alloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 { unsafe { malloc(l.size()) } }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) { unsafe { sdallocx(p, l.size(), 0) } }
}
#[global_allocator]
static A: Alloc = Alloc;

#[track_caller]
#[inline]
fn sat_sub_i64(a: i64, b: i64) -> i64 {
    a.checked_sub(b).unwrap_or_else(|| {
        report_overflow(0, std::panic::Location::caller());
        a.saturating_sub(b)
    })
}

#[track_caller]
#[inline]
fn sat_add_i64(a: i64, b: i64) -> i64 {
    a.checked_add(b).unwrap_or_else(|| {
        report_overflow(0, std::panic::Location::caller());
        a.saturating_add(b)
    })
}

#[track_caller]
#[inline]
fn sat_add_u64(a: u64, b: u64) -> u64 {
    a.checked_add(b).unwrap_or_else(|| {
        report_overflow(0, std::panic::Location::caller());
        a.saturating_add(b)
    })
}

#[inline]
fn clamp_to_i64(x: f64) -> i64 {
    finite_clamp(x, i64::MIN as f64, i64::MAX as f64) as i64
}

#[derive(Debug)]
pub struct SolvencyArgs { pub x: u64 }
pub enum Failure { A(String), B(String) }

#[inline(never)]
fn fee_bridge(
    scales: [f64; 6],
    min_cross: &f64,
    max_staking_discount: &f64,
    max_keep: &f64,
    args: &SolvencyArgs,
    min_add: &f64,
    max_cross: &f64,
) -> Option<Failure> {
    expose(
        scales
            .into_par_iter()
            .flat_map(|scale| {
                (1..=10_000_000u64)
                    .into_par_iter()
                    .map(move |n| (scale, n))
            })
            .filter_map(move |(scale, n)| {
                let ntli: i64 = n.try_into().unwrap();
                let t = *min_cross;
                let discounted_fee = clamp_to_i64(((1.0 - *max_staking_discount) * t) * scale * (ntli as f64));
                let referral_reward = clamp_to_i64((discounted_fee as f64) * *max_keep);
                if referral_reward < 0 {
                    return Some(Failure::A(format!(
                        "{} @@ [args: {:?}] @ [max_keep: {:?}] @ [discounted_fee: {:?}]",
                        LimitedDisplay(format_args!("invalid fees")),
                        LimitedDisplay(args),
                        LimitedDisplay(max_keep),
                        LimitedDisplay(&discounted_fee),
                    )));
                }
                let base_add_fee = clamp_to_i64((*min_add * scale) * (ntli as f64));
                let net_fee = sat_add_i64(sat_sub_i64(discounted_fee, referral_reward), base_add_fee);
                if net_fee < 0 {
                    return Some(Failure::B(format!(
                        "{} @@ [args: {:?}] @ [ntli: {:?}] @ [scale: {:?}]",
                        LimitedDisplay(format_args!("invalid fees")),
                        LimitedDisplay(args),
                        LimitedDisplay(&ntli),
                        LimitedDisplay(&scale),
                    )));
                }
                let max_fee = clamp_to_i64((scale * *max_cross) * (ntli as f64));
                let max_fee_keep = clamp_to_i64(*max_keep * (max_fee as f64));
                if max_fee_keep < 0 {
                    return Some(Failure::A(format!(
                        "{} @@ [args: {:?}] @ [max_keep: {:?}] @ [max_fee: {:?}]",
                        LimitedDisplay(format_args!("invalid fees")),
                        LimitedDisplay(args),
                        LimitedDisplay(max_keep),
                        LimitedDisplay(&max_fee),
                    )));
                }
                let total = sat_add_u64(
                    (max_fee_keep as u64) + (max_fee.max(0) as u64),
                    base_add_fee.unsigned_abs(),
                );
                if total >= n {
                    return Some(Failure::B(format!(
                        "{} @@ [args: {:?}] @ [ntli: {:?}] @ [scale: {:?}]",
                        LimitedDisplay(format_args!("invalid fee rounding")),
                        LimitedDisplay(args),
                        LimitedDisplay(&ntli),
                        LimitedDisplay(&scale),
                    )));
                }
                None
            }),
    )
}
#[inline(never)]
fn search<I: ParallelIterator<Item = Failure>>(rows: I) -> Option<Failure> {
    rows.find_first(|_| true)
}
fn expose<I: ParallelIterator<Item = Failure>>(rows: I) -> Option<Failure> {
    let entry = std::hint::black_box(search::<I> as fn(I) -> Option<Failure>);
    entry(rows)
}
fn main() {
    let args = SolvencyArgs { x: 1 };
    let r = fee_bridge(std::hint::black_box([1.0; 6]), &1.0, &0.1, &0.2, &args, &0.0, &1.0);
    std::hint::black_box(r);
}
