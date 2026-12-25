//! Root-input projections for remaining recovered Exchange slots:
//! - Slot 8 `bridge2` (`Bridge2`, `#115` `0x44e7090`)
//! - Slot 10 `c_staking` (`CStaking`, `#115` `0x3d26c30`)

use super::{
    named_checkpoint_typed::{
        bridge::{
            Bridge2, DepositVote, Event, EventId, Quantity, Quorum, Reserve, Signature, UserNonce,
            Voters, WithdrawalVote,
        },
        stake::{
            CStaking, EpochTracker, JailQuorum, ProposalCategory, ValidatorStakes, VoteChoice,
        },
    },
    state_file_inputs::{Sink, path_at},
    state_guards::BucketGuard,
};
use crate::abci_hash::ReductionNode as Node;
use node115_checkpoint_clock_text::time_producer::DateTime;

fn opt_clock(sink: &mut Sink, path: &[u64], t: Option<DateTime>) {
    sink.tagged(path, t.is_some(), |s, q| s.clock(q, t.unwrap()));
}

fn put_bucket_guard(sink: &mut Sink, path: &[u64], g: &BucketGuard) {
    sink.word(&path_at(path, 0), g.last_bucket);
    sink.word(&path_at(path, 1), g.bucket_millis.get());
}

fn event_disc(ev: Event) -> u64 {
    match ev {
        Event::Deposit => 0,
        Event::InvalidatedWithdrawal => 1,
        Event::RequestedWithdrawal => 2,
        Event::FinalizedWithdrawal => 3,
        Event::FinalizedValidatorSetUpdate => 4,
        Event::RequestedValidatorSetUpdateEvent => 5,
    }
}

fn put_event_id(sink: &mut Sink, path: &[u64], id: &EventId) {
    sink.word(&path_at(path, 0), id.block_number);
    sink.word(&path_at(path, 1), id.tx_index);
    sink.byte_enum(&path_at(path, 2), event_disc(id.event));
    sink.word(&path_at(path, 3), id.event_index);
    sink.put(&path_at(path, 4), &id.tx_hash.0);
}

fn put_user_nonce(sink: &mut Sink, path: &[u64], un: &UserNonce) {
    sink.put(&path_at(path, 0), &un.user.0);
    sink.word(&path_at(path, 1), un.nonce);
}

fn put_quantity_le(sink: &mut Sink, path: &[u64], q: Quantity) {
    // ethers/alloy U256 is stored little-endian in x86-64 memory (verified via
    // RE-009-node115-abci-bridge-checkpoint live #115 replay: 0x123 -> 23 01 00..).
    let mut le = q.0;
    le.reverse();
    sink.put(path, &le);
}

fn put_signature(sink: &mut Sink, path: &[u64], sig: &Signature) {
    put_quantity_le(sink, &path_at(path, 0), sig.r);
    put_quantity_le(sink, &path_at(path, 1), sig.s);
    sink.put(&path_at(path, 2), &[sig.v.0]);
}

fn put_sig_voters(sink: &mut Sink, path: &[u64], voters: &Voters<Signature>) {
    let p0 = path_at(path, 0);
    let p0k = path_at(&p0, 0);
    let p0v = path_at(&p0, 1);
    for (k, sig) in &voters.vks {
        sink.put(&p0k, &k.0);
        put_signature(sink, &p0v, sig);
    }
    sink.word(&path_at(&p0, 2), voters.vks.len() as u64);
    // hvs is Empty (0 entries).
    sink.word(&path_at(&path_at(path, 1), 2), 0);
}

fn put_unit_voters(sink: &mut Sink, path: &[u64], voters: &Voters) {
    let p0 = path_at(path, 0);
    let p0k = path_at(&p0, 0);
    let p0v = path_at(&p0, 1);
    for k in voters.vks.keys() {
        sink.put(&p0k, &k.0);
        sink.put(&p0v, &[]);
    }
    sink.word(&path_at(&p0, 2), voters.vks.len() as u64);
    // hvs is Empty (0 entries).
    sink.word(&path_at(&path_at(path, 1), 2), 0);
}

/// Exchange slot 8 `bridge2` (`Bridge2`, `#115` `0x44e7090`).
pub(super) fn project_bridge2(b: &Bridge2) -> Node {
    let mut sink = Sink::default();

    // [0] eth_id_to_deposit_votes (Tracker::First).
    {
        let tr = &b.eth_id_to_deposit_votes;
        sink.string(&[0, 0], &tr.name);
        sink.word(&[0, 1, 0], tr.hsc.q.0);
        sink.word(&[0, 1, 1], tr.hsc.i.0);
        sink.put(&[0, 1, 2], &[]);
        for (ev, st) in &tr.i {
            put_event_id(&mut sink, &[0, 2, 0], ev);
            match &st.qst {
                Quorum::Q(DepositVote { user, usd }) => {
                    sink.put(&[0, 2, 1, 0, 0, 0], &user.0);
                    sink.word(&[0, 2, 1, 0, 0, 1], *usd);
                    sink.word(&[0, 2, 1, 0, 1], 0);
                }
                Quorum::N => sink.word(&[0, 2, 1, 0, 1], 1),
            }
            for (vote, voters) in &st.vts {
                sink.put(&[0, 2, 1, 1, 0, 0], &vote.user.0);
                sink.word(&[0, 2, 1, 1, 0, 1], vote.usd);
                for k in voters.vks.keys() {
                    sink.put(&[0, 2, 1, 1, 1, 0, 0], &k.0);
                    sink.put(&[0, 2, 1, 1, 1, 0, 1], &[]);
                }
                sink.word(&[0, 2, 1, 1, 1, 0, 2], voters.vks.len() as u64);
                for u in voters.hvs.keys() {
                    sink.put(&[0, 2, 1, 1, 1, 1, 0], &u.0);
                    sink.put(&[0, 2, 1, 1, 1, 1, 1], &[]);
                }
                sink.word(&[0, 2, 1, 1, 1, 1, 2], voters.hvs.len() as u64);
            }
            sink.word(&[0, 2, 1, 1, 2], st.vts.len() as u64);
        }
        sink.word(&[0, 2, 2], tr.i.len() as u64);
    }

    // [1] finished_deposits_data.
    for (ev, dep) in &b.finished_deposits_data {
        put_event_id(&mut sink, &[1, 0], ev);
        sink.put(&[1, 1, 0], &dep.user.0);
        sink.word(&[1, 1, 1], dep.usd);
        sink.clock(&[1, 1, 2], dep.time);
    }
    sink.word(&[1, 2], b.finished_deposits_data.len() as u64);

    // [2] dvp: Vec<(DateTime, EventId)>.
    for (dt, ev) in &b.dvp {
        sink.clock(&[2, 0, 0], *dt);
        put_event_id(&mut sink, &[2, 0, 1], ev);
    }
    sink.word(&[2, 1], b.dvp.len() as u64);

    // [3] dvpd: Seconds.
    sink.word(&[3], b.dvpd.0);

    // [4] dvs: BTreeMap<User, DepositStats>.
    for (user, st) in &b.dvs {
        sink.put(&[4, 0], &user.0);
        opt_clock(&mut sink, &[4, 1, 0], st.ms);
        sink.word(&[4, 1, 1], st.nv);
        sink.word(&[4, 1, 2], st.ne);
    }
    sink.word(&[4, 2], b.dvs.len() as u64);

    // [5] lfd: Option<DateTime>.
    opt_clock(&mut sink, &[5], b.lfd);

    // [6] withdrawal_signatures (Tracker::Second).
    {
        let tr = &b.withdrawal_signatures;
        sink.string(&[6, 0], &tr.name);
        sink.empty_branch(&[6, 1]);
        for (un, st) in &tr.i {
            put_user_nonce(&mut sink, &[6, 2, 0], un);
            match &st.qst {
                Quorum::Q(WithdrawalVote { destination, usd }) => {
                    sink.put(&[6, 2, 1, 0, 0, 0], &destination.0);
                    sink.word(&[6, 2, 1, 0, 0, 1], *usd);
                    sink.word(&[6, 2, 1, 0, 1], 0);
                }
                Quorum::N => sink.word(&[6, 2, 1, 0, 1], 1),
            }
            for (vote, voters) in &st.vts {
                sink.put(&[6, 2, 1, 1, 0, 0], &vote.destination.0);
                sink.word(&[6, 2, 1, 1, 0, 1], vote.usd);
                put_sig_voters(&mut sink, &[6, 2, 1, 1, 1], voters);
            }
            sink.word(&[6, 2, 1, 1, 2], st.vts.len() as u64);
        }
        sink.word(&[6, 2, 2], tr.i.len() as u64);
    }

    // [7] withdrawal_finalized_votes (Tracker::Third).
    {
        let tr = &b.withdrawal_finalized_votes;
        sink.string(&[7, 0], &tr.name);
        sink.empty_branch(&[7, 1]);
        for (un, st) in &tr.i {
            put_user_nonce(&mut sink, &[7, 2, 0], un);
            match &st.qst {
                Quorum::Q(word) => {
                    sink.put(&[7, 2, 1, 0, 0], &word.0);
                    sink.word(&[7, 2, 1, 0, 1], 0);
                }
                Quorum::N => sink.word(&[7, 2, 1, 0, 1], 1),
            }
            for (word, voters) in &st.vts {
                sink.put(&[7, 2, 1, 1, 0], &word.0);
                put_unit_voters(&mut sink, &[7, 2, 1, 1, 1], voters);
            }
            sink.word(&[7, 2, 1, 1, 2], st.vts.len() as u64);
        }
        sink.word(&[7, 2, 2], tr.i.len() as u64);
    }

    // [8] finished_withdrawal_to_time.
    for (un, &dt) in &b.finished_withdrawal_to_time {
        put_user_nonce(&mut sink, &[8, 0], un);
        sink.clock(&[8, 1], dt);
    }
    sink.word(&[8, 2], b.finished_withdrawal_to_time.len() as u64);

    // [9] validator_set_signatures (Tracker::Fourth).
    {
        let tr = &b.validator_set_signatures;
        sink.string(&[9, 0], &tr.name);
        sink.empty_branch(&[9, 1]);
        for (&epoch, st) in &tr.i {
            sink.word(&[9, 2, 0], epoch);
            match &st.qst {
                Quorum::Q(_) => {
                    sink.put(&[9, 2, 1, 0, 0], &[]);
                    sink.word(&[9, 2, 1, 0, 1], 0);
                }
                Quorum::N => sink.word(&[9, 2, 1, 0, 1], 1),
            }
            for voters in st.vts.values() {
                sink.put(&[9, 2, 1, 1, 0], &[]);
                put_sig_voters(&mut sink, &[9, 2, 1, 1, 1], voters);
            }
            sink.word(&[9, 2, 1, 1, 2], st.vts.len() as u64);
        }
        sink.word(&[9, 2, 2], tr.i.len() as u64);
    }

    // [10] validator_set_finalized_votes (Tracker::Fifth).
    {
        let tr = &b.validator_set_finalized_votes;
        sink.string(&[10, 0], &tr.name);
        sink.empty_branch(&[10, 1]);
        for (&epoch, st) in &tr.i {
            sink.word(&[10, 2, 0], epoch);
            match &st.qst {
                Quorum::Q(_) => {
                    sink.put(&[10, 2, 1, 0, 0], &[]);
                    sink.word(&[10, 2, 1, 0, 1], 0);
                }
                Quorum::N => sink.word(&[10, 2, 1, 0, 1], 1),
            }
            for voters in st.vts.values() {
                sink.put(&[10, 2, 1, 1, 0], &[]);
                put_unit_voters(&mut sink, &[10, 2, 1, 1, 1], voters);
            }
            sink.word(&[10, 2, 1, 1, 2], st.vts.len() as u64);
        }
        sink.word(&[10, 2, 2], tr.i.len() as u64);
    }

    // [11] bal: unit, [12] last_pruned_deposit_block_number, [13] oaw, [14] r.
    sink.unit(&[11], b.bal);
    sink.word(&[12], b.last_pruned_deposit_block_number);
    sink.flag(&[13], b.oaw);
    match b.r {
        Reserve::B => sink.word(&[14, 2], 0),
        Reserve::C { i, a } => {
            sink.unit(&[14, 0], i);
            sink.unit(&[14, 1], a);
            sink.word(&[14, 2], 1);
        }
    }

    sink.finish()
}

fn put_validator_stakes(sink: &mut Sink, path: &[u64], vs: &ValidatorStakes) {
    sink.tagged(&path_at(path, 0), vs.max_n_validators.is_some(), |s, q| {
        s.word(q, vs.max_n_validators.unwrap());
    });
    let p1 = path_at(path, 1);
    let p1k = path_at(&p1, 0);
    let p1v = path_at(&p1, 1);
    for (u, st) in &vs.validator_to_stake {
        sink.put(&p1k, &u.0);
        sink.unit(&path_at(&p1v, 0), st.e.0);
        sink.unit(&path_at(&p1v, 1), st.t.0);
    }
    sink.word(&path_at(&p1, 2), vs.validator_to_stake.len() as u64);
    sink.addr_set(&path_at(path, 2), &vs.hv);
}

fn put_epoch_tracker<V>(
    sink: &mut Sink,
    path: &[u64],
    tr: &EpochTracker<V>,
    mut put_val: impl FnMut(&mut Sink, &[u64], &V),
) {
    let p0 = path_at(path, 0);
    sink.word(&path_at(&p0, 0), tr.epoch_values.initial_round);
    let pm = path_at(&p0, 1);
    let pmk = path_at(&pm, 0);
    let pmv = path_at(&pm, 1);
    for (&round, val) in &tr.epoch_values.round_to_val {
        sink.word(&pmk, round);
        put_val(sink, &pmv, val);
    }
    sink.word(&path_at(&pm, 2), tr.epoch_values.round_to_val.len() as u64);
    put_val(sink, &path_at(path, 1), &tr.current);
    sink.word(&path_at(path, 2), tr.period.0.get());
    sink.word(&path_at(path, 3), tr.n_keep);
    sink.word(&path_at(path, 4), tr.current_round);
}

/// Exchange slot 10 `c_staking` (`CStaking`, `#115` `0x3d26c30`).
pub(super) fn project_c_staking(c: &CStaking) -> Node {
    let mut sink = Sink::default();

    // [0] stakes.
    put_epoch_tracker(&mut sink, &[0], &c.stakes, put_validator_stakes);

    // [1] allowed_validators, [2] allow_all_validators, [3] broadcasters.
    sink.addr_set(&[1], &c.allowed_validators);
    sink.flag(&[2], c.allow_all_validators);
    sink.addr_set(&[3], &c.broadcasters);

    // [4] validator_to_profile.
    for (u, prof) in &c.validator_to_profile {
        sink.put(&[4, 0], &u.0);
        sink.put(&[4, 1, 0, 0], &prof.node_ip.0.octets());
        sink.word(&[4, 1, 0, 1], 0);
        sink.string(&[4, 1, 1], &prof.name);
        sink.string(&[4, 1, 2], &prof.description);
        sink.flag(&[4, 1, 3], prof.delegations_disabled);
        sink.word(&[4, 1, 4], prof.commission_bps);
        sink.put(&[4, 1, 5], &prof.signer.0);
    }
    sink.word(&[4, 2], c.validator_to_profile.len() as u64);

    // [5] delegations.
    for (u, inner) in &c.delegations.user_to_delegations {
        sink.put(&[5, 0, 0], &u.0);
        for (v, del) in inner {
            sink.put(&[5, 0, 1, 0], &v.0);
            sink.clock(&[5, 0, 1, 1, 0], del.time);
            sink.unit(&[5, 0, 1, 1, 1], del.wei.0);
        }
        sink.word(&[5, 0, 1, 2], inner.len() as u64);
    }
    sink.word(&[5, 0, 2], c.delegations.user_to_delegations.len() as u64);
    for (v, ds) in &c.delegations.validator_to_state {
        sink.put(&[5, 1, 0], &v.0);
        sink.unit(&[5, 1, 1, 0], ds.total_delegated.0);
        for (d, ed) in &ds.delegator_to_epoch_delegation {
            sink.put(&[5, 1, 1, 1, 0], &d.0);
            sink.unit(&[5, 1, 1, 1, 1, 0], ed.current.0);
            sink.unit(&[5, 1, 1, 1, 1, 1], ed.lazy_min.0);
            sink.word(&[5, 1, 1, 1, 1, 2], ed.lazy_epoch_round);
        }
        sink.word(&[5, 1, 1, 1, 2], ds.delegator_to_epoch_delegation.len() as u64);
    }
    sink.word(&[5, 1, 2], c.delegations.validator_to_state.len() as u64);

    // [6] proposals.
    for (key, prop) in &c.proposals {
        sink.put(&[6, 0], &key.0);
        sink.string(&[6, 1, 0], &prop.title);
        sink.string(&[6, 1, 1], &prop.description);
        sink.clock(&[6, 1, 2], prop.end);
        for (voter, vote) in &prop.votes {
            sink.put(&[6, 1, 3, 0], &voter.0);
            let choice_disc = match vote.choice {
                VoteChoice::Yes => 0,
                VoteChoice::No => 1,
                VoteChoice::Abstain => 2,
            };
            sink.byte_enum(&[6, 1, 3, 1, 0], choice_disc);
            sink.word(&[6, 1, 3, 1, 1], vote.weight);
        }
        sink.word(&[6, 1, 3, 2], prop.votes.len() as u64);
        sink.put(&[6, 1, 4], &prop.proposer.0);
        sink.word(&[6, 1, 5], prop.quorum);
        let cat_disc = match prop.category {
            ProposalCategory::Accelerated => 0,
            ProposalCategory::Constitutional => 1,
            ProposalCategory::Ecosystem => 2,
            ProposalCategory::Electoral => 3,
        };
        sink.byte_enum(&[6, 1, 6], cat_disc);
    }
    sink.word(&[6, 2], c.proposals.len() as u64);

    // [7] stakes_decay_bucket_guard.
    put_bucket_guard(&mut sink, &[7], &c.stakes_decay_bucket_guard);

    // [8] jailed_signers.
    put_epoch_tracker(&mut sink, &[8], &c.jailed_signers, |s, p, set| {
        s.addr_set(p, set);
    });

    // [9] jvt: JailVoteTracker.
    sink.string(&[9, 0], &c.jvt.name);
    sink.empty_branch(&[9, 1]);
    for (u, st) in &c.jvt.i {
        sink.put(&[9, 2, 0], &u.0);
        match st.qst {
            JailQuorum::Q => {
                sink.put(&[9, 2, 1, 0, 0], &[]);
                sink.word(&[9, 2, 1, 0, 1], 0);
            }
            JailQuorum::N => sink.word(&[9, 2, 1, 0, 1], 1),
        }
        for voters in st.vts.values() {
            sink.put(&[9, 2, 1, 1, 0], &[]);
            for (vk, &dt) in &voters.vks {
                sink.put(&[9, 2, 1, 1, 1, 0, 0], &vk.0);
                sink.clock(&[9, 2, 1, 1, 1, 0, 1], dt);
            }
            sink.word(&[9, 2, 1, 1, 1, 0, 2], voters.vks.len() as u64);
            sink.word(&[9, 2, 1, 1, 1, 1, 2], 0);
        }
        sink.word(&[9, 2, 1, 1, 2], st.vts.len() as u64);
    }
    sink.word(&[9, 2, 2], c.jvt.i.len() as u64);

    // [10] jail_until, [11] signer_to_last_manual_unjail_time.
    for (idx, map) in [
        (10u64, &c.jail_until),
        (11, &c.signer_to_last_manual_unjail_time),
    ] {
        for (u, &dt) in map {
            sink.put(&[idx, 0], &u.0);
            sink.clock(&[idx, 1], dt);
        }
        sink.word(&[idx, 2], map.len() as u64);
    }

    // [12] retired_signers.
    for (u, rs) in &c.retired_signers {
        sink.put(&[12, 0], &u.0);
        sink.put(&[12, 1, 0], &rs.validator.0);
        sink.word(&[12, 1, 1], rs.last_epoch_round);
    }
    sink.word(&[12, 2], c.retired_signers.len() as u64);

    // [13] native_token_reserve: Option<Wei>.
    sink.tagged(&[13], c.native_token_reserve.is_some(), |s, q| {
        s.unit(q, c.native_token_reserve.unwrap().0);
    });

    // [14] stage_reward_bucket_guard.
    put_bucket_guard(&mut sink, &[14], &c.stage_reward_bucket_guard);

    // [15] validator_to_staged_rewards.
    for (u, &w) in &c.validator_to_staged_rewards {
        sink.put(&[15, 0], &u.0);
        sink.unit(&[15, 1], w.0);
    }
    sink.word(&[15, 2], c.validator_to_staged_rewards.len() as u64);

    // [16] distribute_reward_bucket_guard.
    put_bucket_guard(&mut sink, &[16], &c.distribute_reward_bucket_guard);

    // [17] user_states.
    for (u, st) in &c.user_states {
        sink.put(&[17, 0], &u.0);
        sink.unit(&[17, 1, 0], st.b.0);
        opt_clock(&mut sink, &[17, 1, 1], st.l);
    }
    sink.word(&[17, 2], c.user_states.len() as u64);

    // [18] pending_withdrawals.
    for (dt, list) in &c.pending_withdrawals.queue.0 {
        sink.clock(&[18, 0, 0], *dt);
        for w in list {
            sink.put(&[18, 0, 1, 0, 0], &w.user.0);
            sink.unit(&[18, 0, 1, 0, 1], w.wei.0);
        }
        sink.word(&[18, 0, 1, 1], list.len() as u64);
    }
    sink.word(&[18, 0, 2], c.pending_withdrawals.queue.0.len() as u64);
    for (u, tw) in &c.pending_withdrawals.user_to_total_withdrawal {
        sink.put(&[18, 1, 0], &u.0);
        sink.unit(&[18, 1, 1, 0], tw.wei.0);
        sink.word(&[18, 1, 1, 1], tw.n);
    }
    sink.word(
        &[18, 1, 2],
        c.pending_withdrawals.user_to_total_withdrawal.len() as u64,
    );

    // [19] self_delegation_requirement, [20] disabled_validators.
    sink.unit(&[19], c.self_delegation_requirement.0);
    sink.addr_set(&[20], &c.disabled_validators);

    // [21] disabled_node_ips: BTreeSet<NodeIp>.
    for ip in &c.disabled_node_ips {
        sink.put(&[21, 0, 0], &ip.0.octets());
        sink.word(&[21, 0, 1], 0);
    }
    sink.word(&[21, 1], c.disabled_node_ips.len() as u64);

    // [22] validator_to_state.
    for (u, vs) in &c.validator_to_state {
        sink.put(&[22, 0], &u.0);
        sink.clock(&[22, 1, 0], vs.register_time);
        sink.clock(&[22, 1, 1], vs.last_signer_change_time);
        sink.flag(&[22, 1, 2], vs.delegations_blocked);
    }
    sink.word(&[22, 2], c.validator_to_state.len() as u64);

    // [23] lsc, [24] gms, [25] vms.
    sink.clock(&[23], c.lsc);
    sink.word(&[24], c.gms.0);
    sink.word(&[25], c.vms.0);

    sink.finish()
}
