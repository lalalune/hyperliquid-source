// Iterator adapted from src/node115-base/src/l1_map.rs (MIT).
// Layout and arithmetic follow the BOLE account_value projection.
use native::Meta;
use std::collections::btree_map;
pub enum Iter<'a, K, V> {
    Small(std::collections::vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(rows) => rows.next().map(|(key, value)| (key, value)),
            Self::Large(rows) => rows.next(),
        }
    }

    // The child-peer sequence writer at 0x504582c uses the remaining
    // lengths of both ring spans or the tree iterator's remaining count.
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(rows) => rows.size_hint(),
            Self::Large(rows) => rows.size_hint(),
        }
    }
}

impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self {
            Self::Small(rows) => Iter::Small(rows.iter()),
            Self::Large(rows) => Iter::Large(rows.iter()),
        }
    }
}

#[repr(C)]
pub struct Pool {
    ltv: Option<u64>,
    price: u64,
    reserved: [u64; 5],
    sides: [Side; 2],
    tail: [u64; 6],
}

#[derive(Default)]
pub struct Summary {
    debt: u64,
    collateral: u64,
    weights: [u64; 3],
    other: u64,
}

fn weight(ratio: u64, step: u128) -> u64 {
    let one = SCALE as u128;
    let r = ratio as u128;
    (if r >= one / 2 {
        (r + step * one) / (step + 1)
    } else {
        r * (step + 1) * one / (one + step * r)
    }) as u64
}

fn add(dst: &mut u64, amount: u64) {
    *dst = dst.checked_add(amount).unwrap_or_else(|| {
        report::report(0);
        dst.saturating_add(amount)
    });
}

#[inline(never)]
fn account(
    positions: &L1Map<u64, Position>,
    pools: &L1Map<u64, Pool>,
    meta: &Meta,
    except: Option<u64>,
) -> Result<Summary, u8> {
    let mut s = Summary::default();
    for (&key, pos) in positions.iter() {
        let pool = pools.get(&key).ok_or(9u8)?;
        let convert = |n, up| native::value(n, key as usize, pool.price, up, meta).ok_or(7u8);
        let shares = |i: usize| {
            mul_div(pos.0[i].shares, pool.sides[i].index, SCALE, i == 0).map_err(|e| e as u8)
        };
        let dest = if pool.ltv.is_some() {
            &mut s.collateral
        } else {
            &mut s.other
        };
        add(dest, convert(shares(1)?, false)?);
        add(&mut s.debt, convert(shares(0)?, true)?);
        if let Some(r) = pool.ltv.filter(|_| except != Some(key)) {
            let ratios = [r, weight(r, 1), weight(r, 2)];
            for (dst, w) in s.weights.iter_mut().zip(ratios) {
                let n = mul_div(shares(1)?, w, SCALE, false).map_err(|e| e as u8)?;
                add(dst, convert(n, false)?);
            }
        }
    }
    Ok(s)
}

#[inline(never)]
pub fn health(
    positions: &L1Map<u64, Position>,
    pools: &L1Map<u64, Pool>,
    meta: &Meta,
) -> Result<u8, u8> {
    let v = account(positions, pools, meta, None)?;
    Ok(if v.debt > v.weights[2] {
        0
    } else if v.debt > v.weights[1] {
        1
    } else if v.debt > v.weights[0] {
        2
    } else {
        3
    })
}

pub fn find(pools: &L1Map<u64, Pool>, token: u64) -> Option<&Pool> {
    pools.get(&token)
}
pub fn price(pools: &L1Map<u64, Pool>, token: u64) -> Option<u64> {
    pools.get(&token).map(|p| p.price)
}
pub fn first(map: &L1Map<u64, Position>) -> Option<&Position> {
    map.iter().next().map(|(_, v)| v)
}
pub fn excluding(
    positions: &L1Map<u64, Position>,
    pools: &L1Map<u64, Pool>,
    meta: &Meta,
    token: u64,
) -> Result<Summary, u8> {
    account(positions, pools, meta, Some(token))
}
