//! 0x41d5d90: turn an archived wire block into the node block, or reject it.
use block::*;
use types::*;

/// The target writes the 16-bit code 0x165 at +8 of a 16-byte aligned error; the other variants are unknown.
#[repr(align(16))]
pub struct Error(pub u16);

struct Roots {
    ommers: B256,
    transactions: B256,
    withdrawals: Option<B256>,
}

#[inline]
fn roots(b: &Body) -> Roots {
    Roots {
        ommers: root(&b.ommers),
        transactions: root(&b.transactions),
        withdrawals: b.withdrawals.as_ref().map(|w| root(w)),
    }
}

#[inline(never)]
pub fn convert(w: Wire) -> Result<Block, Error> {
    let block: Block = w.into();
    #[cfg(not(neg_late_body))]
    let (sealed, body) = (&block.header, &block.body);
    #[cfg(neg_late_body)]
    let sealed = &block.header;
    let header = &sealed.header;
    if sealed.hash() != header.hash_slow() {
        return Err(Error(0x165));
    }
    #[cfg(neg_late_body)]
    let body = &block.body;
    #[cfg(neg_bool_check)]
    if !consistent(header, body) {
        return Err(Error(0x165));
    }
    #[cfg(not(neg_bool_check))]
    {
        #[cfg(not(neg_locals))]
        let Roots { ommers, transactions, withdrawals } = roots(body);
        #[cfg(neg_locals)]
        let (ommers, transactions) = (root(&body.ommers), root(&body.transactions));
        #[cfg(neg_locals)]
        let withdrawals = body.withdrawals.as_ref().map(|w| root(w));
        let state = if header.number == 0 { EMPTY_ROOT } else { B256([0; 32]) };
        if header.state_root != state
            || !body.ommers.is_empty()
            || header.ommers_hash != ommers
            || header.transactions_root != transactions
        {
            return Err(Error(0x165));
        }
        let withdrawals = if header.number == 0 { Some(EMPTY_ROOT) } else { withdrawals };
        #[cfg(not(neg_plain_ne))]
        let differs = match header.withdrawals_root {
            None => withdrawals.is_some(),
            _ => header.withdrawals_root != withdrawals,
        };
        #[cfg(neg_plain_ne)]
        let differs = header.withdrawals_root != withdrawals;
        if differs {
            return Err(Error(0x165));
        }
    }
    Ok(block)
}

#[cfg(neg_bool_check)]
#[inline(always)]
fn consistent(header: &Header, body: &Body) -> bool {
    let Roots { ommers, transactions, withdrawals } = roots(body);
    let state = if header.number == 0 { EMPTY_ROOT } else { B256([0; 32]) };
    let expected = || if header.number == 0 { Some(EMPTY_ROOT) } else { withdrawals };
    header.state_root == state
        && body.ommers.is_empty()
        && header.ommers_hash == ommers
        && header.transactions_root == transactions
        && match header.withdrawals_root {
            None => expected().is_none(),
            _ => header.withdrawals_root == expected(),
        }
}

/// A second caller of each root function, as in the target; keeps them out of line.
pub fn other_roots(b: &Body, i: usize) -> B256 {
    match i {
        0 => root(&b.transactions),
        1 => root(&b.ommers),
        _ => root(b.withdrawals.as_deref().unwrap_or(&[])),
    }
}
