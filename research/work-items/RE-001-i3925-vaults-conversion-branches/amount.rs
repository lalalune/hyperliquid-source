#![forbid(unsafe_code)]

use node115_vault_weight_update::amount::AmountStore;
use std::collections::VecDeque;

#[repr(u8)]
#[derive(Debug, PartialEq, Eq)]
pub enum ConversionError {
    Inconsistent = 2,
    Overflow = 3,
    MissingReserve = 9,
}

#[inline(never)]
fn search4(ring: &VecDeque<(u64, [u64; 4])>, key: &u64) -> Result<usize, usize> {
    ring.binary_search_by(|row| row.0.cmp(key))
}
fn lookup4(store: &AmountStore<4>, key: u64) -> Option<&[u64; 4]> {
    match store {
        AmountStore::Tree(tree) => tree.get(&key),
        AmountStore::Ring(ring) => ring.get(search4(ring, &key).ok()?).map(|e| &e.1),
    }
}

#[inline(never)]
fn search22(ring: &VecDeque<(u64, [u64; 22])>, key: &u64) -> Result<usize, usize> {
    ring.binary_search_by(|row| row.0.cmp(key))
}
fn lookup22(store: &AmountStore<22>, key: u64) -> Option<&[u64; 22]> {
    match store {
        AmountStore::Tree(tree) => tree.get(&key),
        AmountStore::Ring(ring) => ring.get(search22(ring, &key).ok()?).map(|e| &e.1),
    }
}

/// Node #115 0x3694920. The amount caller passes token zero on the supply side.
pub fn convert(
    user: &AmountStore<4>,
    token: u64,
    borrow: bool,
    reserves: &AmountStore<22>,
) -> Result<u64, ConversionError> {
    lookup22(reserves, token).map_or(Err(ConversionError::MissingReserve), |reserve| {
        let side = usize::from(!borrow);
        let index = reserve[11 + 4 * side];
        let Some(row) = lookup4(user, token) else {
            return Ok(0);
        };
        let shares = row[1 + 2 * side];
        let product = u128::from(shares) * u128::from(index);
        const SCALE: u128 = 100_000_000_000_000;
        let quotient = if borrow {
            product.div_ceil(SCALE)
        } else {
            product / SCALE
        };
        let amount = u64::try_from(quotient).map_err(|_| ConversionError::Overflow)?;
        if shares == 0 && amount != 0 {
            return Err(ConversionError::Inconsistent);
        }
        Ok(amount)
    })
}
