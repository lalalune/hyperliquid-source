//! The rewards of stakers, which blocks stage, pay and delegate.
//!
//! The rules are those of `node115_staking::end_block`. The periods and the
//! reserve are part of the state. Without periods, blocks pay nothing.

use action_wire::Address;
use global_constants::ChainName;
use l1_shared::chain_ext::{ChainKind, chain_wrapper_addresses};
use node115_staking::end_block::{RewardBlock, RewardCycle};
use node115_staking::rewards::StakingPeriodicBuckets;

use crate::block_actions::{native_token, staking_time};
use crate::engine::chain_to_staking_chain;
use crate::ledgers::{Ledgers, put, take};

/// `0x3c3f780`, which `end_block` calls at `0x548994c`: rewards, then the rows
/// of the epochs, then the decay. An error refuses the block.
pub(crate) fn end_block(ledgers: &mut Ledgers, chain: ChainName) -> Result<(), String> {
    let decay = ledgers.rewards.buckets != StakingPeriodicBuckets::default() && pay(ledgers, chain)?;
    let Ledgers { epochs, validators, delegations, l1_validators, .. } = ledgers;
    epochs.end_block_with_members(validators, delegations, &l1_validators.members);
    if decay {
        delegations.decay_stakes();
    }
    Ok(())
}

/// Returns whether a decay is due.
fn pay(ledgers: &mut Ledgers, chain: ChainName) -> Result<bool, String> {
    let max_supply = native_token(&ledgers.spot).and_then(|token| ledgers.spot.token_to_max_supply.get(&token)).copied();
    let now = staking_time(ledgers.replay.time_ms()).ok_or("invalid block time")?;
    let chain = chain_to_staking_chain(chain);
    let kind = ChainKind::from_byte(chain as u8).ok_or("unknown chain")?;
    let Ledgers { rewards, epochs, validators, delegations, withdrawals, .. } = ledgers;
    // The weights ask `0x46f40b0`, as for `CSignerAction`.
    validators.protected_validators = chain_wrapper_addresses(kind)?.iter().copied().collect();
    delegations.user_balances = std::mem::take(&mut withdrawals.user_balances);
    delegations.pending_withdrawals =
        withdrawals.pending_by_user.iter().map(|(user, pending)| (*user, pending.pending_wei)).collect();
    let (history, clock) = (&epochs.history, epochs.current_round);
    let block = RewardBlock { chain, now, max_supply, history, clock, validators };
    let outcome = rewards.pay(block, delegations, &mut withdrawals.long_term_lockups);
    withdrawals.user_balances = std::mem::take(&mut delegations.user_balances);
    delegations.pending_withdrawals.clear();
    // #115 only logs a stake that overflows here (`0x4225b6c`), and keeps the old one.
    delegations.add_overflow_alerts = 0;
    validators.protected_validators.clear();
    Ok(outcome.decay)
}

/// All zero bytes for the default.
pub(crate) fn encode(rewards: &RewardCycle) -> Vec<u8> {
    let mut out = Vec::new();
    let b = &rewards.buckets;
    put(&mut out, (b.stage_period_ms, b.last_stage_bucket));
    put(&mut out, (b.distribute_period_ms, b.last_distribute_bucket));
    put(&mut out, (b.decay_period_ms, b.last_decay_bucket));
    put(&mut out, rewards.reserve);
    put(&mut out, rewards.staged.iter().map(|(v, wei)| (*v, *wei)).collect::<Vec<_>>());
    out
}

pub(crate) fn decode(input: &mut &[u8]) -> Result<RewardCycle, String> {
    let mut out = RewardCycle::default();
    let b = &mut out.buckets;
    (b.stage_period_ms, b.last_stage_bucket) = take(input)?;
    (b.distribute_period_ms, b.last_distribute_bucket) = take(input)?;
    (b.decay_period_ms, b.last_decay_bucket) = take(input)?;
    out.reserve = take(input)?;
    out.staged = take::<Vec<(Address, u64)>>(input)?.into_iter().collect();
    Ok(out)
}

#[cfg(test)]
pub(crate) fn sample() -> RewardCycle {
    RewardCycle {
        buckets: StakingPeriodicBuckets {
            stage_period_ms: 180,
            last_stage_bucket: 181,
            distribute_period_ms: 182,
            last_distribute_bucket: 183,
            decay_period_ms: 184,
            last_decay_bucket: 185,
        },
        reserve: Some(186),
        staged: [([187; 20], 188), ([189; 20], 190)].into(),
    }
}
