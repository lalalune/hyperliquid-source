//! Saturating percent scaling of a pair of U256 quantities (node 115 0x4f360f0, called from the l1/src/qtys code
//! at 0x55ffc90 and 0x5600b00). The multiply helper is the stand-in of RE-010-node115-evm-action-product for
//! 0x15511c0 (vendored ruint 1.21.1 generic addmul); the node's own U256 multiply wrapper is not established.
use ruint::aliases::U256;

#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn overflowing_mul(left: U256, right: U256) -> (U256, bool) {
    let mut result = [0; 4];
    let overflow = ruint::algorithms::addmul(&mut result, left.as_limbs(), right.as_limbs());
    (U256::from_limbs(result), overflow)
}

/// Saturating product; the node retries the multiplication once before saturating (as in RE-010).
fn saturating_mul(left: U256, right: U256) -> U256 {
    let mut result = overflowing_mul(left, right);
    if !result.1 {
        return result.0;
    }
    result = overflowing_mul(left, right);
    if !result.1 {
        return result.0;
    }
    U256::MAX
}

fn pct(x: U256) -> U256 {
    saturating_mul(U256::from(100u64), x)
}

#[inline(never)]
pub fn scale(x: [U256; 2]) -> [U256; 2] {
    x.map(pct)
}

fn main() {
    std::hint::black_box(scale as fn(_) -> _);
}
