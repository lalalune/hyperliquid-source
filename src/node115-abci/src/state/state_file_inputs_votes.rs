//! Root-input projections for remaining Exchange slots:
//! - Slot 39 `validator_l1_vote_tracker` (`ValidatorL1VoteTracker`, `#115` `0x35c41c0`)
//! - Slot 31 `hyper_evm` (`HyperEvm` + paired RocksDB `LtHashes`, `#115` `0x566ff20`)

use super::{
    named_checkpoint_typed::{
        hyper::{BuildBlockContext, Erc20Transfer, HyperEvm},
        vote_trackers::{
            Policy, Quorum, ValidatorL1VoteTracker,
            actions::{
                Hint, Instance, Outcome, OutcomeArgs, PricedInstance, Role, Settlement,
                SubDeployerKind, Template, ValidatorAction,
            },
        },
    },
    state_file_inputs::{Sink, path_at},
};
use crate::{
    abci_hash::{
        Blake3Hasher, ReductionNode as Node, ReductionRow, blake3_hash,
        validator_vote_key::{
            self, Choice, Fields0, Fields2, Fields7, Fields9, NamedMap, VoteKey,
        },
    },
    lt_hash::{LT_HASH_BYTES, LtHashes},
};

fn u256_le(be: [u8; 32]) -> [u8; 32] {
    let mut le = be;
    le.reverse();
    le
}

fn empty_leaf() -> Node {
    Node::Leaf(blake3_hash(&[]))
}

fn word_leaf(v: u64) -> Node {
    Node::Leaf(blake3_hash(&v.to_le_bytes()))
}

fn opt_group(children: impl IntoIterator<Item = Option<Node>>) -> Node {
    Node::Nested(
        children
            .into_iter()
            .enumerate()
            .filter_map(|(i, value)| {
                value.map(|value| ReductionRow {
                    index: i as u64,
                    value,
                })
            })
            .collect(),
    )
}

struct ColStream(Option<Blake3Hasher>);

impl ColStream {
    fn new() -> Self {
        Self(None)
    }

    fn append(&mut self, bytes: &[u8]) {
        self.0.get_or_insert_with(Blake3Hasher::new).update(bytes);
    }

    fn word(&mut self, value: u64) {
        self.append(&value.to_le_bytes());
    }

    fn string(&mut self, s: &str) {
        self.word(s.len() as u64);
        self.append(s.as_bytes());
    }

    fn finish(self) -> Option<Node> {
        self.0.map(|h| Node::Leaf(h.finalize()))
    }
}

fn hint_disc(h: &Hint) -> u8 {
    // #115 KeywordHint: DateTime=0, Date=1, String=2, ShortString=3, HlPerp=4, UInt=5, UDecimal=6.
    match h {
        Hint::DateTime => 0,
        Hint::Date => 1,
        Hint::String => 2,
        Hint::ShortString => 3,
        Hint::HlPerp => 4,
        Hint::UInt => 5,
        Hint::UDecimal => 6,
    }
}

fn sub_deployer_disc(k: &SubDeployerKind) -> u8 {
    // #115 OutcomeAction: Associate=0, Question=1, Standalone=2, SettleOutcome=3, SettleQuestion=4.
    match k {
        SubDeployerKind::Associate => 0,
        SubDeployerKind::Question => 1,
        SubDeployerKind::Standalone => 2,
        SubDeployerKind::SettleOutcome => 3,
        SubDeployerKind::SettleQuestion => 4,
    }
}

fn outcome_args(a: &OutcomeArgs) -> Fields0<'_> {
    Fields0(
        a.quote_token,
        [a.name_and_description.0.as_str(), a.name_and_description.1.as_str()],
        [a.side_names.0.as_str(), a.side_names.1.as_str()],
    )
}

fn settlement(s: &Settlement) -> Fields2<'_> {
    Fields2(
        s.outcome,
        s.settle_fraction.as_str(),
        s.details.as_str(),
        [s.name_and_description.0.as_str(), s.name_and_description.1.as_str()],
        [s.side_names.0.as_str(), s.side_names.1.as_str()],
    )
}

fn template(t: &Template) -> Fields7<'_> {
    let choice = match &t.role {
        Role::Standalone(s) => Choice::Two([s.side_names.0.as_str(), s.side_names.1.as_str()]),
        Role::Question => Choice::Empty,
        Role::QuestionOutcome(p) => Choice::One(p.parent.as_str()),
    };
    let hints = t
        .hints
        .iter()
        .map(|(k, v)| (k.as_str(), hint_disc(v)))
        .collect();
    Fields7(
        t.id.as_str(),
        choice,
        [t.name_and_description.0.as_str(), t.name_and_description.1.as_str()],
        hints,
    )
}

fn instance(i: &Instance) -> NamedMap<'_> {
    NamedMap(
        i.id.as_str(),
        i.values
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect(),
    )
}

fn priced_instance(p: &PricedInstance) -> Fields9<'_> {
    Fields9(
        p.id.as_str(),
        p.values
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect(),
        p.fee.as_str(),
    )
}

/// Convert a recovered named `Outcome` into the `#115` `VoteKey` representation
/// shared by Slot 39 (`validator_l1_vote_tracker`) and Slot 32 (`vtg`).
pub(super) fn outcome_to_vote_key(o: &Outcome) -> VoteKey<'_> {
    match o {
        Outcome::RegisterOutcome(a) => VoteKey::V0(outcome_args(a)),
        Outcome::RegisterQuestion(q) => VoteKey::V1(
            q.quote_token,
            [q.question.0.as_str(), q.question.1.as_str()],
            [q.fallback.0.as_str(), q.fallback.1.as_str()],
            q.named_outcomes
                .iter()
                .map(|(a, b)| [a.as_str(), b.as_str()])
                .collect(),
        ),
        Outcome::SettleOutcome(s) => VoteKey::V2(settlement(s)),
        Outcome::SettleQuestion(qs) => VoteKey::V3(
            qs.question,
            qs.settlements.iter().map(settlement).collect(),
            [qs.name_and_description.0.as_str(), qs.name_and_description.1.as_str()],
        ),
        Outcome::ChangeOutcome(d) => VoteKey::V4(d.outcome, d.description.as_str()),
        Outcome::Associate(n) => VoteKey::V5(n.question, outcome_args(&n.args)),
        Outcome::ChangeQuestion(d) => VoteKey::V6(d.question, d.description.as_str()),
        Outcome::RegisterTemplate(t) => VoteKey::V7(template(t)),
        Outcome::RegisterGroup(g) => {
            VoteKey::V8(template(&g.question), g.outcomes.iter().map(template).collect())
        }
        Outcome::OutcomeFromTemplate(p) => VoteKey::V9(priced_instance(p)),
        Outcome::QuestionFromTemplate(q) => VoteKey::V10(
            priced_instance(&q.question),
            q.outcomes.iter().map(instance).collect(),
        ),
        Outcome::AssociateFromTemplate(n) => VoteKey::V11(n.question, instance(&n.outcome)),
        Outcome::SubDeployers(list) => VoteKey::V12(
            list.iter()
                .map(|d| (sub_deployer_disc(&d.variant), d.user.0, u8::from(d.allowed)))
                .collect(),
        ),
    }
}

fn project_validator_action_keys<'a>(
    actions: impl Iterator<Item = &'a ValidatorAction>,
) -> Option<Node> {
    let mut cols: [ColStream; 16] = std::array::from_fn(|_| ColStream::new());
    let mut outcomes = Vec::new();
    for action in actions {
        match action {
            ValidatorAction::D(s) => {
                cols[0].string(s);
                cols[15].word(0);
            }
            ValidatorAction::QuarantineUser((u, b)) => {
                cols[1].append(&u.0);
                cols[2].append(&[u8::from(*b)]);
                cols[15].word(1);
            }
            ValidatorAction::CanonicalTokenDeployer((s, u)) => {
                cols[3].string(s);
                cols[4].append(&u.0);
                cols[15].word(2);
            }
            ValidatorAction::DisablePerpDex((s, b)) => {
                cols[5].string(s);
                cols[6].append(&[u8::from(*b)]);
                cols[15].word(3);
            }
            ValidatorAction::AllowHip3GrowthMode((s, b)) => {
                cols[7].string(s);
                cols[8].append(&[u8::from(*b)]);
                cols[15].word(4);
            }
            ValidatorAction::Outcome(o) => {
                outcomes.push(outcome_to_vote_key(o));
                cols[15].word(5);
            }
            ValidatorAction::ModifyAqav2(m) => {
                cols[10].word(m.token);
                cols[11].append(&m.technical_staker.0);
                cols[12].append(&m.treasury_staker.0);
                cols[13].append(&m.treasury_evm_address.0);
                cols[14].append(&m.evm_rebalance_contract.0);
                cols[15].word(6);
            }
        }
    }
    let mut children = cols.map(ColStream::finish);
    if !outcomes.is_empty() {
        children[9] = Some(validator_vote_key::reduce(&outcomes)?);
    }
    Some(opt_group(children))
}

fn emit_policy(sink: &mut Sink, base: &[u64], p: &Policy) {
    sink.word(&path_at(base, 0), p.q.0);
    sink.word(&path_at(base, 1), p.i.0);
    sink.put(&path_at(base, 2), &[]);
}

/// Slot 39 (`validator_l1_vote_tracker`, `#115` `0x35c41c0`).
pub(super) fn project_validator_l1_vote_tracker(v: &ValidatorL1VoteTracker) -> Option<Node> {
    let interval = opt_group([
        Some(word_leaf(v.prune_bucket_guard.last_bucket)),
        Some(word_leaf(v.prune_bucket_guard.bucket_millis.get())),
    ]);

    let at2 = if v.at2.is_empty() {
        opt_group([None, None, Some(word_leaf(0))])
    } else {
        let keys_node = project_validator_action_keys(v.at2.keys())?;
        let mut sink = Sink::default();
        for at in v.at2.values() {
            // [0] eti
            sink.clock(&[0], at.eti);

            // [1] vtr: [0] name, [1] hsc Policy, [2] i: BTreeMap<Nil, ValidatorState>
            sink.string(&[1, 0], &at.vtr.name);
            emit_policy(&mut sink, &[1, 1], &at.vtr.hsc);
            for st in at.vtr.i.values() {
                sink.put(&[1, 2, 0], &[]);
                // [1, 2, 1, 0] qst: Resolved(Nil) => tag 0 + unit leaf, Unresolved => tag 1
                match st.qst {
                    Quorum::Resolved(_) => {
                        sink.put(&[1, 2, 1, 0, 0], &[]);
                        sink.word(&[1, 2, 1, 0, 1], 0);
                    }
                    Quorum::Unresolved => {
                        sink.word(&[1, 2, 1, 0, 1], 1);
                    }
                }
                // [1, 2, 1, 1] vts: BTreeMap<Nil, Voters>
                for voters in st.vts.values() {
                    sink.put(&[1, 2, 1, 1, 0], &[]);
                    for user in voters.vks.keys() {
                        sink.put(&[1, 2, 1, 1, 1, 0, 0], &user.0);
                        sink.put(&[1, 2, 1, 1, 1, 0, 1], &[]);
                    }
                    sink.word(&[1, 2, 1, 1, 1, 0, 2], voters.vks.len() as u64);
                    for user in voters.hvs.keys() {
                        sink.put(&[1, 2, 1, 1, 1, 1, 0], &user.0);
                        sink.put(&[1, 2, 1, 1, 1, 1, 1], &[]);
                    }
                    sink.word(&[1, 2, 1, 1, 1, 1, 2], voters.hvs.len() as u64);
                }
                sink.word(&[1, 2, 1, 1, 2], st.vts.len() as u64);
            }
            sink.word(&[1, 2, 2], at.vtr.i.len() as u64);

            // [2] qre
            sink.flag(&[2], at.qre);

            // [3] sta: [0] vas (UserMap<Wei> with unit), [1] qsf
            for (user, wei) in &at.sta.vas {
                sink.put(&[3, 0, 0], &user.0);
                sink.unit(&[3, 0, 1], wei.0);
            }
            sink.word(&[3, 0, 2], at.sta.vas.len() as u64);
            sink.word(&[3, 1], at.sta.qsf.0);
        }
        opt_group([
            Some(keys_node),
            Some(sink.finish()),
            Some(word_leaf(v.at2.len() as u64)),
        ])
    };

    let active = Node::Leaf(blake3_hash(&[u8::from(v.active)]));
    let hc = opt_group([
        Some(word_leaf(v.hc.q.0)),
        Some(word_leaf(v.hc.i.0)),
        Some(empty_leaf()),
    ]);
    Some(opt_group([Some(interval), Some(at2), Some(active), Some(hc)]))
}

fn emit_block_context(sink: &mut Sink, base: &[u64], ctx: &BuildBlockContext) {
    // [0] mempool: [0] address_to_txs, [1] len
    let p0 = path_at(base, 0);
    let tm = path_at(&p0, 0);
    let tm_keys = path_at(&tm, 0);
    let tm_vals = path_at(&tm, 1);
    let tm_rows = path_at(&tm_vals, 0);
    let tm_r_clock = path_at(&tm_rows, 0);
    let tm_r_hash = path_at(&tm_rows, 1);
    let tm_rlens = path_at(&tm_vals, 1);
    for (addr, txs) in &ctx.mempool.address_to_txs {
        sink.put(&tm_keys, &addr.0);
        for (dt, tx) in txs {
            sink.clock(&tm_r_clock, *dt);
            sink.put(&tm_r_hash, &tx.transaction_hash().0);
        }
        sink.word(&tm_rlens, txs.len() as u64);
    }
    sink.word(&path_at(&tm, 2), ctx.mempool.address_to_txs.len() as u64);
    sink.word(&path_at(&p0, 1), ctx.mempool.len);

    // [1] bucket_guard: [0] last_bucket, [1] bucket_millis
    let p1 = path_at(base, 1);
    sink.word(&path_at(&p1, 0), ctx.bucket_guard.last_bucket);
    sink.word(&path_at(&p1, 1), ctx.bucket_guard.bucket_millis.get());

    // [2] latest_block: Option<SealedHeader>
    sink.tagged(&path_at(base, 2), ctx.latest_block.is_some(), |s, q| {
        s.put(q, &ctx.latest_block.as_ref().unwrap().0.header.hash.0);
    });
}

fn emit_erc20_transfers(sink: &mut Sink, base: &[u64], rows: &[Erc20Transfer]) {
    let ep = path_at(base, 0);
    for e in rows {
        sink.word(&path_at(&ep, 0), e.token);
        sink.put(&path_at(&ep, 1), &e.system_address.0);
        sink.put(&path_at(&ep, 2), &e.contract.0);
        sink.put(&path_at(&ep, 3), &u256_le(e.wei.0));
        sink.put(&path_at(&ep, 4), &e.user.0);
        sink.tagged(&path_at(&ep, 5), e.send_to_evm_data.is_some(), |s, q| {
            let d = e.send_to_evm_data.as_ref().unwrap();
            s.put(&path_at(q, 0), &d.destination_recipient.0);
            s.put(&path_at(q, 1), &d.destination_chain_id.0.to_le_bytes());
            s.word(&path_at(q, 2), d.gas_limit);
            s.word(&path_at(q, 3), d.nonce);
            let p4 = path_at(q, 4);
            s.word(&p4, d.data.0.len() as u64);
            s.put(&p4, &d.data.0);
        });
    }
    sink.word(&path_at(base, 1), rows.len() as u64);
}

/// Slot 31 (`hyper_evm`, `#115` `0x566ff20`) using paired RocksDB `evm_db`
/// `LtHashes`. Because the named MessagePack wire carries `NoEvmDb`, callers
/// must explicitly supply the paired `LtHashes`; absent `LtHashes` leaves slot
/// 31 unavailable rather than fabricating zero accumulators.
pub(super) fn project_hyper_evm(evm: &HyperEvm, lt_hashes: &LtHashes) -> Node {
    let mut sink = Sink::default();

    // [0] state2: [0.0] Some([accounts_hash, contracts_hash, storage_hash]), [0.1] block_hashes.
    for (i, acc) in [
        &lt_hashes.accounts_hash,
        &lt_hashes.contracts_hash,
        &lt_hashes.storage_hash,
    ]
    .into_iter()
    .enumerate()
    {
        let idx = i as u64;
        sink.word(&[0, 0, 0, idx, 0], acc.n_elements);
        sink.word(&[0, 0, 0, idx, 1], acc.n_bytes);
        sink.put(&[0, 0, 0, idx, 2, 0], &acc.hash);
        sink.word(&[0, 0, 0, idx, 2, 1], LT_HASH_BYTES as u64);
    }
    sink.word(&[0, 0, 1], 1);
    for (k, v) in &evm.state2.block_hashes {
        // #115 live memory: block_hashes key is LE U256, value is BE B256.
        sink.put(&[0, 1, 0], &u256_le(k.0));
        sink.put(&[0, 1, 1], &v.0);
    }
    sink.word(&[0, 1, 2], evm.state2.block_hashes.len() as u64);

    // [1] latest_block2 (hash validated against Header::seal_hash by Block::read).
    sink.put(&[1], &evm.latest_block2.0.header.hash.0);

    // [2] small_block_context, [3] big_block_context.
    emit_block_context(&mut sink, &[2], &evm.small_block_context);
    emit_block_context(&mut sink, &[3], &evm.big_block_context);

    // [4, 7, 10, 14] bools.
    sink.flag(&[4], evm.is_initialized);
    sink.flag(&[7], evm.l1_transfers_enabled);
    sink.flag(&[10], evm.ul);
    sink.flag(&[14], evm.dt);

    // [5] l1_to_evm_native_token_queue: Vec<(U256 LE, Address)>.
    for t in &evm.l1_to_evm_native_token_queue {
        sink.put(&[5, 0, 0], &u256_le(t.wei.0));
        sink.put(&[5, 0, 1], &t.user.0);
    }
    sink.word(&[5, 1], evm.l1_to_evm_native_token_queue.len() as u64);

    // [6] l1_to_evm_erc20_queue, [12] ft.
    emit_erc20_transfers(&mut sink, &[6], &evm.l1_to_evm_erc20_queue);
    emit_erc20_transfers(&mut sink, &[12], &evm.ft);

    // [8] disabled_core_writer_actions: BTreeSet<(u8, u64)>.
    for &(b, id) in &evm.disabled_core_writer_actions {
        sink.put(&[8, 0, 0], &[b.0]);
        sink.word(&[8, 0, 1], id);
    }
    sink.word(&[8, 1], evm.disabled_core_writer_actions.len() as u64);

    // [9] put: BTreeMap<User, Wei> (with unit).
    for (user, wei) in &evm.put {
        sink.put(&[9, 0], &user.0);
        sink.unit(&[9, 1], wei.0);
    }
    sink.word(&[9, 2], evm.put.len() as u64);

    // [11] ub: U256 LE.
    sink.put(&[11], &u256_le(evm.ub.0));

    // [13] mrb: Option<u64>.
    sink.tagged(&[13], evm.mrb.is_some(), |s, q| {
        s.word(q, evm.mrb.unwrap());
    });

    sink.finish()
}
