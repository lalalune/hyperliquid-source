// MIT. Compile-only model of the gas allowance shared by the two simulations.
use ruint::aliases::U256;
use std::convert::Infallible;

#[repr(C)]
pub struct Tx {
    prefix: [u64; 10],
    price: u128,
    value: U256,
    rest: [u8; 104],
    #[cfg(shift)]
    offset: u8,
    address: [u8; 20],
}
#[repr(C)]
struct Account {
    funds: U256,
    opaque: [u64; 5],
    code: Option<Arc<Code>>,
    tail: u32,
}

type Context = [u64; 19];
type Reply = Result<Option<Account>, Infallible>;

extern "Rust" {
    fn basic(cache: &mut Context, key: [u8; 20]) -> Reply;
}

// Only the Rust call boundary is modeled. No implementation is linked.
#[inline(never)]
fn lookup(cache: &mut Context, key: [u8; 20]) -> Reply {
    // SAFETY: the intended callee must implement the declared Rust ABI.
    unsafe { basic(cache, key) }
}

#[inline(never)]
fn gas(cache: &mut Context, tx: &Tx) -> Result<u64, (U256, U256)> {
    let initial = lookup(cache, tx.address)
        .ok()
        .flatten()
        .map(|account| account.funds)
        .unwrap_or_default();
    #[cfg(not(reverse))]
    let error = (tx.value, initial);
    #[cfg(reverse)]
    let error = (initial, tx.value);
    let spare = initial.checked_sub(tx.value).ok_or(error)?;
    let quotient = spare.checked_div(U256::from(tx.price)).unwrap_or_default();
    Ok(quotient.saturating_to())
}

pub fn keep(cache: &mut Context, tx: &Tx) {
    let _ = black_box(gas(cache, tx));
}
