//! MIT. RE-007 #3916, Linux x86-64 node #115, static comparison only.
//! Extends the MIT RE-007-risk-spot-{pools,prefix} probes.
//! Field names are hypotheses. Only the observed slices of records are modeled.
use std::{fmt, mem::forget, num::NonZeroU64, ptr::NonNull};

#[repr(u16, align(16))]
#[allow(dead_code)]
enum RiskError {
    // Endpoints model the observed 0x1a2 absent niche.
    DuplicateVault([u8; 20]) = 0,
    // A recursive drop stand-in keeps the out-of-line destructor and 112-byte
    // enclosing layout. The original 0x89 branch performs an indirect drop.
    // No payload layout or behavior is claimed for this arm.
    Opaque(Box<Self>, [u8; 96]) = 0x89,
    Addition = 0xc3,
    // +32 is the amount stored by the producer. Its use beyond this site is open.
    Distribution(String, u64) = 0x109,
    Disabled = 0x1a1,
}

impl fmt::Debug for RiskError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self)
    }
}
impl fmt::Display for RiskError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Addition => f.write_str("Add result error"),
            Self::Distribution(..) => f.write_str("Could not evenly distribute token balances"),
            // Only the two constructed errors are reconstructed.
            _ => Err(fmt::Error),
        }
    }
}
#[repr(C)]
pub struct Asset {
    pad: [u8; 24],
    lot: u8,
    wei: u8,
}
#[repr(C)]
pub struct Token {
    pad: [u64; 6],
    asset: Asset,
    tail: [u8; 270],
}
#[repr(C)]
pub struct Meta<'a> {
    pad: [u64; 4],
    tokens: &'a [Token],
}
#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct Referral {
    tag: u64,
    amount: u64,
}
#[repr(C)]
#[derive(Default)]
pub struct Fees {
    referral: Referral,
    skip: [u64; 3],
    builder: i64,
    opaque: [u8; 16],
    payment: u64,
    gap: [u64; 3],
    fee: u64,
    rebate: u64,
    trial: u64,
}
#[inline(never)]
fn scale(asset: &Asset) -> u64 {
    fn checked(a: &Asset) -> Option<u64> {
        10_u64.checked_pow(a.wei.checked_sub(a.lot)?.into())
    }
    checked(asset).unwrap()
}
#[derive(Default)]
#[repr(C)]
pub struct Pools {
    fees: [u64; 2],
    rebates: [u64; 2],
}
#[repr(usize)]
#[derive(Clone, Copy)]
enum Slot {
    BaseFee = 0,
    QuoteFee = 8,
    BaseRebate = 16,
    QuoteRebate = 24,
}
impl Pools {
    fn field(&mut self, slot: Slot) -> &mut u64 {
        // SAFETY: repr(C) leaves no gaps in these two arrays. Each
        // Slot designates one aligned u64 inside this exclusive borrow.
        unsafe { &mut *(self as *mut Self).byte_add(slot as usize).cast::<u64>() }
    }
}
fn extra(ask: bool) -> Slot {
    if ask {
        Slot::QuoteRebate
    } else {
        Slot::BaseRebate
    }
}
fn main() {
    std::hint::black_box(collect_rows as unsafe fn(*mut Input) -> Vec<Row>);
    std::hint::black_box(
        distribute_checked
            as fn(Vec<Row>, u64, NonZeroU64, u64) -> Result<(Vec<Row>, u64), RiskError>,
    );
    std::hint::black_box((
        accumulate
            as fn(&mut Pools, &usize, bool, NonZeroU64, &Fees, &Meta) -> (Option<u64>, Option<u64>),
        scale as fn(&Asset) -> u64,
    ));
}
#[inline(always)]
#[track_caller]
fn add(dst: &mut u64, amount: u64) {
    *dst = match dst.checked_add(amount) {
        Some(v) => v,
        None => Err(RiskError::Addition).unwrap(),
    };
}
#[no_mangle]
pub fn accumulate(
    p: &mut Pools,
    index: &usize,
    ask: bool,
    price: NonZeroU64,
    f: &Fees,
    meta: &Meta,
) -> (Option<u64>, Option<u64>) {
    let Fees {
        fee: raw_fee,
        rebate: raw_rebate,
        referral,
        trial,
        ..
    } = *f;
    // Snapshot the token selection before any pool write.
    let index = *index;
    // Unwrap the amount separately from token lookup. The two panic sites differ.
    let convert = |raw| compute(index, meta, raw, price).unwrap();
    let fee = if raw_fee != 0 {
        let (i, a) = if ask {
            (Slot::QuoteFee, raw_fee)
        } else {
            (Slot::BaseFee, convert(raw_fee))
        };
        add(p.field(i), a);
        Some(a)
    } else {
        None
    };
    let rebate = if raw_rebate != 0 {
        let (i, a) = if ask {
            (Slot::BaseRebate, convert(raw_rebate))
        } else {
            (Slot::QuoteRebate, raw_rebate)
        };
        add(p.field(i), a);
        Some(a)
    } else {
        None
    };
    if referral.tag & 1 != 0 {
        add(p.field(extra(ask)), referral.amount)
    }
    // The target compares 0 with the signed word and tests the overflow flag.
    if f.builder != i64::MIN {
        add(p.field(extra(ask)), f.payment)
    }
    if trial != 0 {
        add(p.field(extra(ask)), trial)
    }
    (fee, rebate)
}

fn compute(index: usize, meta: &Meta, raw: u64, price: NonZeroU64) -> Option<u64> {
    let factor = scale(&meta.tokens.get(index).unwrap().asset);
    u64::try_from(raw as u128 * factor as u128 / price.get() as u128).ok()
}
// A row copies a full 24-byte prefix. The 20-byte ID interpretation
// comes from the enclosing holder pipeline.
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct User(pub [u8; 20]);
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Row(pub User, pub u64);

#[repr(C)]
struct Owned {
    buf: NonNull<Row>,
    ptr: NonNull<Row>,
    cap: usize,
    end: *mut Row,
}
impl Drop for Owned {
    #[inline(always)]
    fn drop(&mut self) {
        // SAFETY: only a live, exclusively owned Vec buffer can reach this arm.
        // Rows are Copy, so there is no element destruction to perform.
        unsafe {
            drop(Vec::from_raw_parts(self.buf.as_ptr(), 0, self.cap));
        }
    }
}
#[repr(C)]
struct Input<'a> {
    rows: Owned,
    target: &'a u64,
    denom: &'a u64,
    min: &'a u64,
    total: &'a mut wei::Wei,
    err: &'a mut Option<RiskError>,
}
/// Consume a descriptor with a guard that frees the input on unwinding.
/// # Safety
/// The caller transfers exclusive ownership of the original Vec allocation.
/// The input must outlive the call without being read or dropped again.
/// Its cursor lies in [base, end] and rows from the cursor to end are initialized.
#[no_mangle]
unsafe fn collect_rows(input: *mut Input) -> Vec<Row> {
    struct Pending(*mut Owned);
    impl Drop for Pending {
        #[inline(always)]
        fn drop(&mut self) {
            // SAFETY: the guard is disarmed when the returned Vec takes over.
            unsafe {
                std::ptr::drop_in_place(self.0);
            }
        }
    }
    // SAFETY: the descriptor belongs exclusively to this call.
    let input = unsafe { &mut *input };
    let pending = Pending(&raw mut input.rows);
    let buf = input.rows.buf.as_ptr();
    // Reproduce the observed capacity-before-cursor load order. These two
    // ordinary, initialized fields are valid for read_volatile. No MMIO or
    // concurrent writes are assumed. The control build uses ordinary reads.
    #[cfg(unordered)]
    let (cap, mut ptr) = (input.rows.cap, input.rows.ptr.as_ptr());
    #[cfg(not(unordered))]
    let cap = unsafe { std::ptr::read_volatile(&raw const input.rows.cap) };
    #[cfg(not(unordered))]
    let mut ptr = unsafe { std::ptr::read_volatile(&raw const input.rows.ptr) }.as_ptr();
    let end = input.rows.end;
    let mut dst = buf;
    let err = &mut *input.err;
    let target = input.target;
    let denom = input.denom;
    let min = input.min;
    let total = &mut *input.total;
    let result = loop {
        if ptr == end {
            break None;
        }
        // SAFETY: the end check precedes this in-range read and advance.
        let Row(user, weight) = unsafe { ptr.read() };
        ptr = unsafe { ptr.add(1) };
        let amount = estimate(weight, target, denom).unwrap();
        let marginal = wei::Wei(amount);
        if amount < *min {
            continue;
        }
        if let Some(sum) = total.0.checked_add(amount) {
            total.0 = sum;
            // SAFETY: at most one row is written per consumed row. The write
            // cursor stays strictly behind the next unread row.
            unsafe {
                dst.write(Row(user, amount));
                dst = dst.add(1);
            }
            continue;
        }
        break Some(RiskError::Distribution(
            format!(
                "error while computing existing token balances total_wei={:?} marginal_wei={:?}",
                *total, marginal
            ),
            amount,
        ));
    };
    if let Some(e) = result {
        *err = Some(e)
    }
    forget(pending);
    // SAFETY: the output prefix is initialized, within the original allocation,
    // and the guard no longer owns the allocation. No elements need drop.
    unsafe { Vec::from_raw_parts(buf, dst.offset_from_unsigned(buf), cap) }
}
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn estimate(weight: u64, target: &u64, denom: &u64) -> Option<u64> {
    let n = *target as f64;
    let ratio = weight as f64 / *denom as f64;
    let x = (0.0..=1.01).contains(&ratio).then_some(ratio)? * n;
    let amount = if !x.is_finite() {
        0.0
    } else if x > u64::MAX as f64 {
        u64::MAX as f64
    } else {
        x
    } as u64;
    Some(amount)
}
/// Establish the allocation and ownership preconditions from a safe Vec.
/// This models the observed iterator call, before the caller checks the error.
#[inline(always)]
fn allocate(
    rows: Vec<Row>,
    target: u64,
    denom: u64,
    min: u64,
    total: &mut wei::Wei,
    err: &mut Option<RiskError>,
) -> Vec<Row> {
    let (buf, len, cap) = rows.into_raw_parts();
    // SAFETY: a Vec's base is non-null even with zero capacity. Its end is
    // one past its last initialized element, or equal to its base when empty.
    let rows = unsafe {
        let ptr = NonNull::new_unchecked(buf);
        Owned {
            buf: ptr,
            ptr,
            cap,
            end: buf.add(len),
        }
    };
    let mut input = std::mem::ManuallyDrop::new(Input {
        rows,
        target: &target,
        denom: &denom,
        min: &min,
        total,
        err,
    });
    // SAFETY: the allocation is unique and the call consumes it even on panic.
    unsafe { collect_rows(&mut *input) }
}
/// Mirrors the error handoff around 0x3bfd4d6. The caller supplies a nonzero
/// denominator. Sorting, total validation and later reconciliation are outside
/// this slice. On carry the temporary prefix is dropped, not returned.
#[no_mangle]
fn distribute_checked(
    rows: Vec<Row>,
    target: u64,
    denom: NonZeroU64,
    min: u64,
) -> Result<(Vec<Row>, u64), RiskError> {
    let mut total = wei::Wei(0);
    let mut err = None;
    let prefix = allocate(rows, target, denom.get(), min, &mut total, &mut err);
    match err {
        Some(error) => Err(error),
        None => Ok((prefix, total.0)),
    }
}
#[cfg(test)]
mod tests;
