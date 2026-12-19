// The outer niche comes from the same 25-variant event type as deposit.
// Only the two observed encodings of the smaller leader record are known.
#[repr(C)]
pub struct Receipt {
    pub event: DepositOutput,
    pub keep: i64,
    pub leader: Option<Leader>,
}

// Candidate projection of the same event family with a single address.
pub enum Leader {
    V0,
    V1,
    V2,
    V3,
    V4,
    V5,
    V6,
    Paid(f64, User),
    V8(String, u64, u64),
    V9,
    V10,
    V11,
    V12,
    V13,
    V14,
    V15,
    V16,
    V17,
    V18,
    V19,
    V20,
    V21,
    V22,
    V23,
    V24,
}

// Only the force and cell shape are in scope. Neither site reads the value.
static CELL: std::sync::LazyLock<[u64; 3]> = std::sync::LazyLock::new(|| [0; 3]);

fn consume_basis(value: u64, spent: u64) -> u64 {
    value.checked_sub(spent).unwrap_or_else(|| {
        report(0, Location::caller());
        0
    })
}

#[inline(never)]
pub fn settle(
    v: &mut Vault,
    user: &User,
    limit: i64,
    time: &Time,
    ctx: &mut Context,
    ratio: f64,
) -> Option<Receipt> {
    let total = equity(v, &View(ctx.0, ctx.1, ctx.2), &v.relationship);
    let rest = subtract(total, position(ratio * total as f64));
    let base = subtract(total, rest);
    let record = v.followers.lookup(user)?;
    let balance = available(ctx.0, v.vault_address) as i64;
    let gap = subtract(base, balance).max(0);
    let (held, fraction) = if base > balance {
        let low = base as u64 as f64 / 1e6;
        let high = balance as u64 as f64 / 1e6;
        let (ok, scale) = inline_ratio(high, low);
        if ok == 0 {
            return None;
        }
        // The sum has no value consumer but can report a second overflow.
        let (difference, overflow) = base.overflowing_sub(balance);
        if overflow {
            report(0, Location::caller());
        }
        let _ = add(rest, difference);
        let adjusted = ratio * scale;
        std::sync::LazyLock::force(&CELL);
        (balance, adjusted)
    } else {
        (base, ratio)
    };
    if fraction > record.share {
        return None;
    }
    let before = i64::try_from(record.deposited).unwrap();
    let (ok, q) = inline_ratio(fraction, record.share);
    if ok == 0 {
        return None;
    }
    let basis = position(q * before as f64);
    std::sync::LazyLock::force(&CELL);
    let spent = u64::try_from(basis).ok()?;
    let key = v.vault_address;
    if held > available(ctx.0, key) as i64 {
        diagnostic(L1Err::V52);
        return None;
    }
    let debit_amount = held.max(0);
    debit(ctx.0, key, debit_amount as u64);
    ctx.0.balance = subtract(ctx.0.balance, debit_amount);
    let delta = position(fraction * total as f64).saturating_neg();
    add_deposit(v, *user, delta, total, time, &View(ctx.0, ctx.1, ctx.2));
    let record = v.followers.lookup(user).unwrap();
    record.deposited = consume_basis(record.deposited, spent);
    let raw = position(subtract(held, basis) as f64 * v.leader_commission);
    if raw > 0 {
        credit(ctx.0, v.leader, raw as u64);
        ctx.0.balance = add(ctx.0.balance, raw);
    }
    let fee = raw.max(0);
    let keep = subtract(held, fee);
    credit(ctx.0, *user, keep.max(0) as u64);
    ctx.0.balance = add(ctx.0.balance, keep.max(0));
    record.net = subtract(record.net, keep);
    let fee_usd = fee as f64 / 1e6;
    let fields = [
        limit as f64 / 1e6,
        fee_usd,
        subtract(subtract(limit, held), gap) as f64 / 1e6,
        basis as f64 / 1e6,
        keep as f64 / 1e6,
    ];
    Some(Receipt {
        event: DepositOutput::V5(fields, v.vault_address, *user),
        keep,
        leader: if raw > 0 {
            Some(Leader::Paid(fee_usd, v.leader))
        } else {
            None
        },
    })
}
