//! Account state that blocks and gossip do not carry: staking balances and
//! withdrawals, spot balances, builder fee approvals, nonces, the block
//! lane and trigger orders.
//!
//! The encoding is local to this engine. It is canonical, so one state has one
//! digest, and `decode` refuses any other spelling of that state.

use std::collections::{BTreeMap, BTreeSet};

use bincode_fork::{Decode, Encode, decode_from_slice, encode_to_vec, standard};
use clearinghouse::spot_clearinghouse::{
    SpotBalance, SpotClearinghouse, SpotTokenSpec, TokenGenesis,
};
use node115_base::l1_map::L1Map;
use node115_assets::pdi::Side;
use node115_assets::qtys::{Px, Sz};
use node115_fees::tiers::BuilderFeeRegistry;
use node115_orderbook::trigger::{Tpsl, TriggerBook, TriggerCondition, TriggerOrder};
use node115_staking::jailing::JailingTime;
use node115_staking::withdrawal_queue::{
    PendingWithdrawalSummary, QueuedWithdrawal, WithdrawalQueueState,
};

type Address = [u8; 20];
type Time = (i32, (u32, u32));
type Amounts = Vec<(Address, u64)>;
/// Identity, amounts, then client and peer identifiers of a trigger order.
type TriggerRow = ((u64, (Address, u8)), ((u64, u64), (u64, u64)), (Option<[u8; 16]>, Option<u64>));

#[derive(Default)]
pub(crate) struct Ledgers {
    pub withdrawals: WithdrawalQueueState,
    pub spot: SpotClearinghouse,
    pub builder_fees: BuilderFeeRegistry,
    pub nonces: L1Map<Address, u64>,
    pub using_big_blocks: bool,
    pub triggers: TriggerBook,
}

fn put<T: Encode>(out: &mut Vec<u8>, value: T) {
    out.extend(encode_to_vec(value, standard()).expect("ledger rows encode to memory"));
}

fn take<T: Decode>(input: &mut &[u8]) -> Result<T, String> {
    let (value, used) = decode_from_slice(input, standard()).map_err(|e| format!("{e:?}"))?;
    *input = &input[used..];
    Ok(value)
}

fn rows<K: Copy, V: Copy>(map: &BTreeMap<K, V>) -> Vec<(K, V)> {
    map.iter().map(|(key, value)| (*key, *value)).collect()
}

fn from_time(time: &JailingTime) -> Time {
    (time.major, (time.seconds, time.nanos))
}

fn to_time((major, (seconds, nanos)): Time) -> JailingTime {
    JailingTime { major, seconds, nanos }
}

fn trigger_row(order: &TriggerOrder) -> TriggerRow {
    let flags = [
        order.side == Side::Bid,
        order.reduce_only,
        order.is_position_tpsl,
        order.trigger.is_market,
        order.trigger.tpsl == Tpsl::Tp,
    ];
    let flags = flags.iter().enumerate().fold(0, |bits, (i, &set)| bits | u8::from(set) << i);
    (
        (order.oid, (order.user, flags)),
        ((order.limit_px.0, order.sz.0), (order.trigger.trigger_px.0, order.timestamp)),
        (order.cloid, order.peer_oid),
    )
}

/// Unknown flag bits are lost here and then refused as not canonical.
fn trigger_order(row: TriggerRow) -> TriggerOrder {
    let ((oid, (user, flags)), ((limit_px, sz), (trigger_px, timestamp)), (cloid, peer_oid)) = row;
    let set = |bit: u8| flags & (1 << bit) != 0;
    TriggerOrder {
        oid,
        user,
        side: if set(0) { Side::Bid } else { Side::Ask },
        limit_px: Px(limit_px),
        sz: Sz(sz),
        reduce_only: set(1),
        is_position_tpsl: set(2),
        trigger: TriggerCondition {
            is_market: set(3),
            trigger_px: Px(trigger_px),
            tpsl: if set(4) { Tpsl::Tp } else { Tpsl::Sl },
        },
        timestamp,
        cloid,
        peer_oid,
    }
}

impl Ledgers {
    /// Empty when there is nothing to record, which keeps the state root of a
    /// checkpoint written before ledgers were stored.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let queue = &self.withdrawals;
        put(&mut out, rows(&queue.user_balances));
        put(&mut out, queue.long_term_lockups.iter().map(|(u, t)| (*u, from_time(t))).collect::<Vec<_>>());
        put(
            &mut out,
            queue
                .pending_by_user
                .iter()
                .map(|(user, row)| (*user, (row.pending_wei, row.pending_count)))
                .collect::<Vec<_>>(),
        );
        put(
            &mut out,
            queue
                .queue_by_maturity
                .iter()
                .map(|(time, due)| (from_time(time), due.iter().map(|w| (w.user, w.wei)).collect()))
                .collect::<Vec<(Time, Amounts)>>(),
        );

        let spot = &self.spot;
        put(
            &mut out,
            spot.tokens
                .iter()
                .map(|t| (t.name.clone(), (t.sz_decimals, t.wei_decimals)))
                .collect::<Vec<_>>(),
        );
        put(
            &mut out,
            spot.user_states
                .iter()
                .map(|(user, tokens)| {
                    let tokens = tokens.iter().map(|(t, b)| (*t, (b.total, (b.hold, b.entry_ntl))));
                    (*user, tokens.collect())
                })
                .collect::<Vec<(Address, Vec<_>)>>(),
        );
        put(
            &mut out,
            spot.token_to_genesis
                .iter()
                .map(|(token, genesis)| {
                    let existing = rows(&genesis.existing_token_balances);
                    let blocked: Vec<_> = genesis.blacklist_users.iter().copied().collect();
                    (*token, (rows(&genesis.user_balances), (existing, blocked)))
                })
                .collect::<Vec<_>>(),
        );
        put(&mut out, rows(&spot.token_to_max_supply));
        put(&mut out, rows(&spot.token_fees_collected));
        put(&mut out, spot.spot_dusting_opted_out_users.iter().copied().collect::<Vec<_>>());

        put(
            &mut out,
            self.builder_fees
                .approvals
                .iter()
                .map(|(pair, rate)| (*pair, rate.to_bits()))
                .collect::<Vec<_>>(),
        );
        put(&mut out, rows(&self.builder_fees.collected_builder_fees));
        let mut nonces: Amounts = self.nonces.iter().map(|(user, nonce)| (*user, *nonce)).collect();
        nonces.sort_unstable();
        put(&mut out, nonces);
        put(&mut out, self.using_big_blocks);
        put(&mut out, self.triggers.iter().map(trigger_row).collect::<Vec<_>>());

        // Empty vectors and an unset flag are all zero bytes.
        if out.iter().all(|&byte| byte == 0) { Vec::new() } else { out }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.is_empty() {
            return Ok(Self::default());
        }
        let mut input = bytes;
        let mut out = Self::default();
        let input = &mut input;
        let queue = &mut out.withdrawals;
        queue.user_balances = take::<Amounts>(input)?.into_iter().collect();
        queue.long_term_lockups =
            take::<Vec<(Address, Time)>>(input)?.into_iter().map(|(u, t)| (u, to_time(t))).collect();
        queue.pending_by_user = take::<Vec<(Address, (u64, u64))>>(input)?
            .into_iter()
            .map(|(user, (pending_wei, pending_count))| {
                (user, PendingWithdrawalSummary { pending_wei, pending_count })
            })
            .collect();
        queue.queue_by_maturity = take::<Vec<(Time, Amounts)>>(input)?
            .into_iter()
            .map(|(time, due)| {
                let due = due.into_iter().map(|(user, wei)| QueuedWithdrawal { user, wei });
                (to_time(time), due.collect())
            })
            .collect();

        let spot = &mut out.spot;
        spot.tokens = take::<Vec<(String, (u8, u8))>>(input)?
            .into_iter()
            .map(|(name, (sz_decimals, wei_decimals))| SpotTokenSpec { name, sz_decimals, wei_decimals })
            .collect();
        spot.user_states = take::<Vec<(Address, Vec<(usize, (u64, (u64, u64)))>)>>(input)?
            .into_iter()
            .map(|(user, tokens)| {
                let tokens = tokens.into_iter().map(|(token, (total, (hold, entry_ntl)))| {
                    (token, SpotBalance { total, hold, entry_ntl })
                });
                (user, tokens.collect())
            })
            .collect();
        spot.token_to_genesis =
            take::<Vec<(usize, (Amounts, (Vec<(usize, u64)>, Vec<Address>)))>>(input)?
                .into_iter()
                .map(|(token, (users, (existing, blocked)))| {
                    let genesis = TokenGenesis {
                        user_balances: users.into_iter().collect(),
                        existing_token_balances: existing.into_iter().collect(),
                        blacklist_users: blocked.into_iter().collect(),
                    };
                    (token, genesis)
                })
                .collect();
        spot.token_to_max_supply = take::<Vec<(usize, u64)>>(input)?.into_iter().collect();
        spot.token_fees_collected = take::<Vec<(usize, u64)>>(input)?.into_iter().collect();
        spot.spot_dusting_opted_out_users =
            take::<Vec<Address>>(input)?.into_iter().collect::<BTreeSet<_>>();

        out.builder_fees.approvals = take::<Vec<((Address, Address), u64)>>(input)?
            .into_iter()
            .map(|(pair, bits)| (pair, f64::from_bits(bits)))
            .collect();
        out.builder_fees.collected_builder_fees = take::<Amounts>(input)?.into_iter().collect();
        for (user, nonce) in take::<Amounts>(input)? {
            out.nonces.insert(user, nonce);
        }
        out.using_big_blocks = take(input)?;
        for row in take::<Vec<TriggerRow>>(input)? {
            out.triggers.insert(trigger_order(row));
        }
        // Trailing bytes, repeated keys and unsorted rows all fail here.
        if out.encode() != bytes {
            return Err("ledger encoding is not canonical".into());
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full() -> Ledgers {
        let mut l = Ledgers::default();
        let time = JailingTime { major: -3, seconds: 4, nanos: 5 };
        l.withdrawals.user_balances.insert([1; 20], u64::MAX);
        l.withdrawals.long_term_lockups.insert([2; 20], time);
        l.withdrawals
            .pending_by_user
            .insert([3; 20], PendingWithdrawalSummary { pending_wei: 6, pending_count: 2 });
        l.withdrawals.queue_by_maturity.insert(
            time,
            vec![QueuedWithdrawal { user: [3; 20], wei: 4 }, QueuedWithdrawal { user: [3; 20], wei: 2 }],
        );
        l.spot.tokens.push(SpotTokenSpec { name: "USDC".into(), sz_decimals: 8, wei_decimals: 8 });
        l.spot
            .user_states
            .entry([4; 20])
            .or_default()
            .insert(0, SpotBalance { total: 9, hold: 8, entry_ntl: 7 });
        l.spot.token_to_genesis.insert(
            1,
            TokenGenesis {
                user_balances: [([5; 20], 10)].into(),
                existing_token_balances: [(0, 11)].into(),
                blacklist_users: [[6; 20]].into(),
            },
        );
        l.spot.token_to_max_supply.insert(1, 12);
        l.spot.token_fees_collected.insert(0, 13);
        l.spot.spot_dusting_opted_out_users.insert([7; 20]);
        l.builder_fees.approvals.insert(([8; 20], [9; 20]), 0.0005);
        l.builder_fees.collected_builder_fees.insert([9; 20], 14);
        l.nonces.insert([0xb; 20], 16);
        l.nonces.insert([0xa; 20], 15);
        for (oid, set) in [(17, true), (18, false)] {
            l.triggers.insert(TriggerOrder {
                oid,
                user: [0xc; 20],
                side: if set { Side::Bid } else { Side::Ask },
                limit_px: Px(19),
                sz: Sz(20),
                reduce_only: !set,
                is_position_tpsl: set,
                trigger: TriggerCondition {
                    is_market: !set,
                    trigger_px: Px(21),
                    tpsl: if set { Tpsl::Tp } else { Tpsl::Sl },
                },
                timestamp: 22,
                cloid: set.then_some([23; 16]),
                peer_oid: (!set).then_some(17),
            });
        }
        l
    }

    #[test]
    fn every_ledger_field_survives_a_round_trip() {
        let (before, bytes) = (full(), full().encode());
        let after = Ledgers::decode(&bytes).unwrap();
        assert_eq!(after.withdrawals, before.withdrawals);
        assert_eq!(after.spot.tokens, before.spot.tokens);
        assert_eq!(after.spot.user_states, before.spot.user_states);
        assert_eq!(format!("{:?}", after.spot), format!("{:?}", before.spot));
        assert_eq!(after.builder_fees, before.builder_fees);
        assert_eq!(after.nonces.get(&[0xa; 20]), Some(&15));
        assert_eq!(after.nonces.len(), 2);
        assert!(after.triggers.iter().eq(before.triggers.iter()) && after.triggers.len() == 2);
    }

    #[test]
    fn only_the_canonical_bytes_decode() {
        assert!(Ledgers::default().encode().is_empty());
        assert!(Ledgers::decode(&[0; 13]).is_err());
        let bytes = full().encode();
        for end in 1..bytes.len() {
            assert!(Ledgers::decode(&bytes[..end]).is_err(), "prefix {end}");
        }
        assert!(Ledgers::decode(&[&bytes[..], &[0]].concat()).is_err());
    }
}
