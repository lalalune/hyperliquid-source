//! Root-input projections for Locus child 1 `cls` (`Clearinghouses`, `#115`
//! `0x43cfeb0 -> 0x3d67690`) and Locus child 2 `scl` (`SpotClearinghouse`,
//! `#115` `0x3bca370`).
//!
//! Together with the other fourteen Locus projections in `state_file_inputs`,
//! these complete all 16/16 Locus children and unlock Exchange slot 0 (`locus`)
//! when every Locus child is present in a named state file.

use super::{
    named_checkpoint_typed::{
        clearing::{
            Action, Clearinghouses, Config, ConfigChange, Deploy, DisabledState, GrowthMode,
            Leverage, MainOrHip3, MarginMode, Oracle, OracleKind, ReferenceKey, ReferenceMode,
            Special, StarAction, UserStates,
        },
        spot_clearing::{
            SpotClearinghouse,
            metadata::{QuoteTokenStatus, SpotMeta, TokenInfo},
            outcomes::{
                KeywordHint, OutcomeAction, OutcomeSpec, OutcomeTracker, SettledOutcomeHistory,
                TemplateRole,
            },
        },
    },
    state_file_inputs::{Sink, path_at},
    state_guards::{BucketGuard, ErrDurGuard},
    state_trackers::DeterministicEma,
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

fn put_err_dur_guard(sink: &mut Sink, path: &[u64], g: &ErrDurGuard) {
    sink.word(&path_at(path, 0), g.err_duration);
    opt_clock(sink, &path_at(path, 1), g.first_err_time);
    opt_clock(sink, &path_at(path, 2), g.last_err_time);
}

fn put_deterministic_ema(sink: &mut Sink, path: &[u64], e: &DeterministicEma) {
    sink.word(&path_at(path, 0), e.num.0);
    sink.word(&path_at(path, 1), e.denom.0);
    sink.word(&path_at(path, 2), e.decay_duration.0);
    opt_clock(sink, &path_at(path, 3), e.last_sample_time);
    sink.word(&path_at(path, 4), e.n_samples);
}

fn put_outcome_spec(sink: &mut Sink, path: &[u64], spec: &OutcomeSpec) {
    let p0 = path_at(path, 0);
    let elem = path_at(&p0, 0);
    for side in [&spec.sides.0, &spec.sides.1] {
        sink.word(&path_at(&elem, 0), side.token);
        sink.string(&path_at(&elem, 1), &side.name);
    }
    sink.word(&path_at(&p0, 1), 2);
    sink.string(&path_at(path, 1), &spec.name);
    sink.string(&path_at(path, 2), &spec.description);
    sink.tagged(&path_at(path, 3), spec.deployer.is_some(), |s, q| {
        s.put(q, &spec.deployer.unwrap().0);
    });
    sink.word(&path_at(path, 4), spec.f.0);
}

fn put_token_info(sink: &mut Sink, path: &[u64], t: &TokenInfo) {
    sink.tagged(&path_at(path, 0), t.deployer.is_some(), |s, q| {
        s.put(q, &t.deployer.unwrap().0);
    });
    let p1 = path_at(path, 1);
    sink.string(&path_at(&p1, 0), &t.spec.name);
    sink.put(&path_at(&p1, 1), &[t.spec.sz_decimals.0]);
    sink.put(&path_at(&p1, 2), &[t.spec.wei_decimals.0]);

    let p2 = path_at(path, 2);
    let p2e = path_at(&p2, 0);
    for spot in &t.spots {
        sink.word(&p2e, spot.0);
    }
    sink.word(&path_at(&p2, 1), t.spots.len() as u64);

    sink.clock(&path_at(path, 3), t.deploy_time);
    sink.unit(&path_at(path, 4), t.deploy_gas_wei.0);
    sink.word(&path_at(path, 5), t.deploy_gas_token);

    sink.tagged(&path_at(path, 6), t.evm_contract.is_some(), |s, q| {
        let c = t.evm_contract.as_ref().unwrap();
        s.put(&path_at(q, 0), &c.address.0);
        s.put(&path_at(q, 1), &[c.evm_extra_wei_decimals.0 as u8]);
    });
    sink.tagged(&path_at(path, 7), t.full_name.is_some(), |s, q| {
        s.string(q, t.full_name.as_deref().unwrap());
    });
    sink.tagged(&path_at(path, 8), t.seeded_usdc.is_some(), |s, q| {
        s.unit(q, t.seeded_usdc.unwrap().0);
    });
    sink.addr_set(&path_at(path, 9), &t.non_circulating_users);
    sink.word(&path_at(path, 10), t.deployer_trading_fee_share);
    sink.tagged(&path_at(path, 11), t.frozen_users.is_some(), |s, q| {
        s.addr_set(q, t.frozen_users.as_ref().unwrap());
    });
    sink.tagged(&path_at(path, 12), t.annotation.is_some(), |s, q| {
        let a = t.annotation.as_ref().unwrap();
        s.clock(&path_at(q, 0), a.last_update_time);
        s.string(&path_at(q, 1), &a.category);
        s.string(&path_at(q, 2), &a.description);
        s.tagged(&path_at(q, 3), a.display_name.is_some(), |s, dq| {
            s.string(dq, a.display_name.as_deref().unwrap());
        });
        let p4 = path_at(q, 4);
        let p4e = path_at(&p4, 0);
        for kw in &a.keywords {
            s.string(&p4e, kw);
        }
        s.word(&path_at(&p4, 1), a.keywords.len() as u64);
    });
}

fn keyword_hint_disc(hint: KeywordHint) -> u64 {
    match hint {
        KeywordHint::DateTime => 0,
        KeywordHint::Date => 1,
        KeywordHint::String => 2,
        KeywordHint::ShortString => 3,
        KeywordHint::HlPerp => 4,
        KeywordHint::UInt => 5,
        KeywordHint::UDecimal => 6,
    }
}

fn outcome_action_disc(action: OutcomeAction) -> u64 {
    match action {
        OutcomeAction::RegisterAndAssociateNamedOutcomeFromTemplate => 0,
        OutcomeAction::RegisterQuestionFromTemplate => 1,
        OutcomeAction::RegisterStandaloneOutcomeFromTemplate => 2,
        OutcomeAction::SettleOutcome => 3,
        OutcomeAction::SettleQuestion => 4,
    }
}

fn put_outcome_tracker(sink: &mut Sink, path: &[u64], d: &OutcomeTracker) {
    for (idx, val) in [
        (0u64, d.nou),
        (1, d.nqu),
        (2, d.fs.0),
        (4, d.ndo),
        (5, d.mut_value),
        (7, d.mdo),
        (8, d.mdod),
        (9, d.mnd),
        (10, d.mao),
        (11, d.mnao),
        (12, d.mnaq),
    ] {
        sink.word(&path_at(path, idx), val);
    }
    for (idx, b) in [(3u64, d.l), (6, d.uoa), (13, d.den)] {
        sink.flag(&path_at(path, idx), b);
    }

    // [14] 1-child wrapper around tem.ntt (0x4428490 -> 0x3c57350).
    let wmap = path_at(&path_at(path, 14), 0);
    let wk = path_at(&wmap, 0);
    let wv = path_at(&wmap, 1);
    for (k, tmpl) in &d.tem.ntt {
        sink.string(&wk, k);
        let rp = path_at(&wv, 0);
        match &tmpl.role {
            TemplateRole::StandaloneOutcome(so) => {
                let p0 = path_at(&rp, 0);
                let p0e = path_at(&p0, 0);
                sink.string(&p0e, &so.side_names.0);
                sink.string(&p0e, &so.side_names.1);
                sink.word(&path_at(&p0, 1), 2);
                sink.word(&path_at(&rp, 2), 0);
            }
            TemplateRole::Question => {
                sink.word(&path_at(&rp, 2), 1);
            }
            TemplateRole::QuestionOutcome(qo) => {
                sink.string(&path_at(&rp, 1), &qo.parent);
                sink.word(&path_at(&rp, 2), 2);
            }
        }
        sink.string(&path_at(&wv, 1), &tmpl.name);
        sink.string(&path_at(&wv, 2), &tmpl.description);
        let kwmap = path_at(&wv, 3);
        let kwk = path_at(&kwmap, 0);
        let kwv = path_at(&kwmap, 1);
        for (kk, &hint) in &tmpl.keywords {
            sink.string(&kwk, kk);
            sink.byte_enum(&kwv, keyword_hint_disc(hint));
        }
        sink.word(&path_at(&kwmap, 2), tmpl.keywords.len() as u64);
    }
    sink.word(&path_at(&wmap, 2), d.tem.ntt.len() as u64);

    // [15] dts: User -> OutcomeDeployerState.
    let p15 = path_at(path, 15);
    let p15k = path_at(&p15, 0);
    let p15v = path_at(&p15, 1);
    for (user, st) in &d.dts {
        sink.put(&p15k, &user.0);
        sink.clock(&path_at(&p15v, 0), st.at);
        sink.word(&path_at(&p15v, 1), st.ndo);
        sink.string(&path_at(&p15v, 2), &st.vnm);
        sink.flag(&path_at(&p15v, 3), st.a);
        let sd = path_at(&p15v, 4);
        let sdk = path_at(&sd, 0);
        let sdv = path_at(&sd, 1);
        for (&act, users) in &st.sd {
            sink.byte_enum(&sdk, outcome_action_disc(act));
            sink.addr_set(&sdv, users);
        }
        sink.word(&path_at(&sd, 2), st.sd.len() as u64);
    }
    sink.word(&path_at(&p15, 2), d.dts.len() as u64);

    // [16] utd: BTreeSet<u64>.
    sink.u64_set(&path_at(path, 16), &d.utd);

    // [17] tto, [18] otq: SeqMap<u64, u64>.
    for (idx, seq) in [(17u64, &d.tto), (18, &d.otq)] {
        let pt = path_at(path, idx);
        let pk = path_at(&pt, 0);
        let pv = path_at(&pt, 1);
        for &(k, v) in &seq.0 {
            sink.word(&pk, k);
            sink.word(&pv, v);
        }
        sink.word(&path_at(&pt, 2), seq.0.len() as u64);
    }

    // [19] ots: SeqMap<OutcomeSpec, u64>.
    let p19 = path_at(path, 19);
    let p19k = path_at(&p19, 0);
    let p19v = path_at(&p19, 1);
    for (k, spec) in &d.ots.0 {
        sink.word(&p19k, *k);
        put_outcome_spec(sink, &p19v, spec);
    }
    sink.word(&path_at(&p19, 2), d.ots.0.len() as u64);

    // [20] qts: SeqMap<QuestionSpec, u64>.
    let p20 = path_at(path, 20);
    let p20k = path_at(&p20, 0);
    let p20v = path_at(&p20, 1);
    for (k, q) in &d.qts.0 {
        sink.word(&p20k, *k);
        sink.string(&path_at(&p20v, 0), &q.name);
        sink.string(&path_at(&p20v, 1), &q.description);
        sink.word(&path_at(&p20v, 2), q.u);
        sink.u64_set(&path_at(&p20v, 3), &q.outcomes);
        sink.u64_set(&path_at(&p20v, 4), &q.settled_outcomes);
    }
    sink.word(&path_at(&p20, 2), d.qts.0.len() as u64);
}

fn put_spot_meta(sink: &mut Sink, path: &[u64], m: &SpotMeta) {
    // [0] spot_infos: Vec<SpotInfo>.
    let p0 = path_at(path, 0);
    let p0e = path_at(&p0, 0);
    for info in &m.spot_infos {
        let tok = path_at(&p0e, 0);
        let toke = path_at(&tok, 0);
        sink.word(&toke, info.tokens.0);
        sink.word(&toke, info.tokens.1);
        sink.word(&path_at(&tok, 1), 2);
        sink.clock(&path_at(&p0e, 1), info.deploy_time);
    }
    sink.word(&path_at(&p0, 1), m.spot_infos.len() as u64);

    // [1] token_infos: Vec<TokenInfo>.
    let p1 = path_at(path, 1);
    let p1e = path_at(&p1, 0);
    for info in &m.token_infos {
        put_token_info(sink, &p1e, info);
    }
    sink.word(&path_at(&p1, 1), m.token_infos.len() as u64);

    // [2] token_id_to_token: BTreeMap<TokenId, u64>.
    let p2 = path_at(path, 2);
    let p2k = path_at(&p2, 0);
    let p2v = path_at(&p2, 1);
    for (id, &tok) in &m.token_id_to_token {
        sink.put(&p2k, &id.0);
        sink.word(&p2v, tok);
    }
    sink.word(&path_at(&p2, 2), m.token_id_to_token.len() as u64);

    // [3] canonical_tokens2: Vec<u64>.
    let p3 = path_at(path, 3);
    let p3e = path_at(&p3, 0);
    for &tok in &m.canonical_tokens2 {
        sink.word(&p3e, tok);
    }
    sink.word(&path_at(&p3, 1), m.canonical_tokens2.len() as u64);

    // [4] allow_duplicate_token_names: bool.
    sink.flag(&path_at(path, 4), m.allow_duplicate_token_names);

    // [5] token_to_approx_usdc_pxs: BTreeMap<u64, Positive>.
    let p5 = path_at(path, 5);
    let p5k = path_at(&p5, 0);
    let p5v = path_at(&p5, 1);
    for (&tok, px) in &m.token_to_approx_usdc_pxs {
        sink.word(&p5k, tok);
        sink.unit(&p5v, px.0.get());
    }
    sink.word(&path_at(&p5, 2), m.token_to_approx_usdc_pxs.len() as u64);

    // [6] liquid_base_tokens: BTreeSet<u64>.
    sink.u64_set(&path_at(path, 6), &m.liquid_base_tokens);

    // [7] token_name_to_canonical_deployer: BTreeMap<String, User>.
    let p7 = path_at(path, 7);
    let p7k = path_at(&p7, 0);
    let p7v = path_at(&p7, 1);
    for (name, user) in &m.token_name_to_canonical_deployer {
        sink.string(&p7k, name);
        sink.put(&p7v, &user.0);
    }
    sink.word(
        &path_at(&p7, 2),
        m.token_name_to_canonical_deployer.len() as u64,
    );

    // [8] token_to_first_time_enabled_as_quote: BTreeMap<u64, DateTime>.
    let p8 = path_at(path, 8);
    let p8k = path_at(&p8, 0);
    let p8v = path_at(&p8, 1);
    for (&tok, &dt) in &m.token_to_first_time_enabled_as_quote {
        sink.word(&p8k, tok);
        sink.clock(&p8v, dt);
    }
    sink.word(
        &path_at(&p8, 2),
        m.token_to_first_time_enabled_as_quote.len() as u64,
    );

    // [9] liquid_quote_tokens: BTreeSet<u64>.
    sink.u64_set(&path_at(path, 9), &m.liquid_quote_tokens);

    // [10] quote_token_to_status: BTreeMap<u64, QuoteTokenStatus>.
    let p10 = path_at(path, 10);
    let p10k = path_at(&p10, 0);
    let p10v = path_at(&p10, 1);
    for (&tok, &status) in &m.quote_token_to_status {
        sink.word(&p10k, tok);
        let disc = match status {
            QuoteTokenStatus::Enabled => 0,
            QuoteTokenStatus::Disabled => 1,
        };
        sink.byte_enum(&p10v, disc);
    }
    sink.word(&path_at(&p10, 2), m.quote_token_to_status.len() as u64);

    // [11] outr: OutcomeTracker.
    put_outcome_tracker(sink, &path_at(path, 11), &m.outr);

    // [12] ta2: BTreeMap<u64, Aqav2TokenInfo>.
    let p12 = path_at(path, 12);
    let p12k = path_at(&p12, 0);
    let p12v = path_at(&p12, 1);
    for (&tok, info) in &m.ta2 {
        sink.word(&p12k, tok);
        sink.put(&path_at(&p12v, 0), &info.tes.0);
        sink.put(&path_at(&p12v, 1), &info.trs.0);
        sink.put(&path_at(&p12v, 2), &info.tea.0);
        sink.put(&path_at(&p12v, 3), &info.erc.0);
        sink.flag(&path_at(&p12v, 4), info.ie);

        let dmap = path_at(&p12v, 5);
        let dk = path_at(&dmap, 0);
        let dv = path_at(&dmap, 1);
        for (&day, &wei) in &info.wo {
            sink.packed_date(&dk, day.packed());
            sink.unit(&dv, wei.0);
        }
        sink.word(&path_at(&dmap, 2), info.wo.len() as u64);

        sink.unit(&path_at(&p12v, 6), info.ts.0);

        let hmap = path_at(&p12v, 7);
        let hk = path_at(&hmap, 0);
        let hv = path_at(&hmap, 1);
        for (&day, row) in &info.history {
            sink.packed_date(&hk, day.packed());
            sink.unit(&path_at(&hv, 0), row.s.0);
            sink.word(&path_at(&hv, 1), row.r.0);
            sink.unit(&path_at(&hv, 2), row.i.0);
            sink.flag(&path_at(&hv, 3), row.a);
        }
        sink.word(&path_at(&hmap, 2), info.history.len() as u64);
    }
    sink.word(&path_at(&p12, 2), m.ta2.len() as u64);

    // [13] dtl: SeqMap<String>.
    let p13 = path_at(path, 13);
    let p13k = path_at(&p13, 0);
    let p13v = path_at(&p13, 1);
    for (user, s) in &m.dtl.0 {
        sink.put(&p13k, &user.0);
        sink.string(&p13v, s);
    }
    sink.word(&path_at(&p13, 2), m.dtl.0.len() as u64);
}

fn put_soh(sink: &mut Sink, path: &[u64], s: &SettledOutcomeHistory) {
    // [0] sots: SeqMap<SettledOutcomeSpec, u64>.
    let p0 = path_at(path, 0);
    let p0k = path_at(&p0, 0);
    let p0v = path_at(&p0, 1);
    for (k, v) in &s.sots.0 {
        sink.word(&p0k, *k);
        put_outcome_spec(sink, &path_at(&p0v, 0), &v.outcome);
        sink.word(&path_at(&p0v, 1), v.f.0);
        sink.string(&path_at(&p0v, 2), &v.description);
    }
    sink.word(&path_at(&p0, 2), s.sots.0.len() as u64);

    // [1] sotq: SeqMap<u64, u64>.
    let p1 = path_at(path, 1);
    let p1k = path_at(&p1, 0);
    let p1v = path_at(&p1, 1);
    for &(k, v) in &s.sotq.0 {
        sink.word(&p1k, k);
        sink.word(&p1v, v);
    }
    sink.word(&path_at(&p1, 2), s.sotq.0.len() as u64);

    // [2] sqts: SeqMap<SettledQuestionSpec, u64>.
    let p2 = path_at(path, 2);
    let p2k = path_at(&p2, 0);
    let p2v = path_at(&p2, 1);
    for (k, v) in &s.sqts.0 {
        sink.word(&p2k, *k);
        sink.string(&path_at(&p2v, 0), &v.name);
        sink.string(&path_at(&p2v, 1), &v.description);
        sink.word(&path_at(&p2v, 2), v.u);
        sink.u64_set(&path_at(&p2v, 3), &v.outcomes);
    }
    sink.word(&path_at(&p2, 2), s.sqts.0.len() as u64);

    // [3] sqp, [4] sqpq: VecDeque<u64>.
    for (idx, q) in [(3u64, &s.sqp), (4, &s.sqpq)] {
        let pq = path_at(path, idx);
        let pqe = path_at(&pq, 0);
        for &val in q {
            sink.word(&pqe, val);
        }
        sink.word(&path_at(&pq, 1), q.len() as u64);
    }
}

/// Locus child 2 `scl` (`SpotClearinghouse`, `#115` `0x3bca370`).
pub(super) fn project_locus_scl(scl: &SpotClearinghouse) -> Node {
    let mut sink = Sink::default();

    // [0] meta.
    put_spot_meta(&mut sink, &[0], &scl.meta);

    // [1] user_states: SeqMap<SpotUserState>.
    for (user, st) in &scl.user_states.0 {
        sink.put(&[1, 0], &user.0);
        for (&tok, bal) in &st.balances {
            sink.word(&[1, 1, 0, 0], tok);
            sink.unit(&[1, 1, 0, 1, 0], bal.total.0);
            sink.unit(&[1, 1, 0, 1, 1], bal.hold.0);
            sink.unit(&[1, 1, 0, 1, 2], bal.entry.0);
        }
        sink.word(&[1, 1, 0, 2], st.balances.len() as u64);

        for (&day, vol) in &st.daily {
            sink.packed_date(&[1, 1, 1, 0], day.packed());
            sink.word(&[1, 1, 1, 1, 0], vol.add);
            sink.word(&[1, 1, 1, 1, 1], vol.cross);
        }
        sink.word(&[1, 1, 1, 2], st.daily.len() as u64);

        sink.word(&[1, 1, 2, 0], st.volume.scaled);
        sink.word(&[1, 1, 2, 1], st.volume.raw);
    }
    sink.word(&[1, 2], scl.user_states.0.len() as u64);

    // [2] daily_exchange_scaled_and_raw_vlms.
    for (&day, vol) in &scl.daily_exchange_scaled_and_raw_vlms {
        sink.packed_date(&[2, 0], day.packed());
        sink.word(&[2, 1, 0], vol.scaled);
        sink.word(&[2, 1, 1], vol.raw);
    }
    sink.word(&[2, 2], scl.daily_exchange_scaled_and_raw_vlms.len() as u64);

    // [3] token_to_genesis.
    for (&tok, genesis) in &scl.token_to_genesis {
        sink.word(&[3, 0], tok);
        for (user, &wei) in &genesis.user_balances {
            sink.put(&[3, 1, 0, 0], &user.0);
            sink.unit(&[3, 1, 0, 1], wei.0);
        }
        sink.word(&[3, 1, 0, 2], genesis.user_balances.len() as u64);
        for (&etok, &wei) in &genesis.existing_token_balances {
            sink.word(&[3, 1, 1, 0], etok);
            sink.unit(&[3, 1, 1, 1], wei.0);
        }
        sink.word(&[3, 1, 1, 2], genesis.existing_token_balances.len() as u64);
        sink.addr_set(&[3, 1, 2], &genesis.blacklist_users);
    }
    sink.word(&[3, 2], scl.token_to_genesis.len() as u64);

    // [4] token_to_max_supply, [5] token_fees_collected.
    for (idx, map) in [
        (4u64, &scl.token_to_max_supply),
        (5, &scl.token_fees_collected),
    ] {
        for (&tok, &wei) in map {
            sink.word(&[idx, 0], tok);
            sink.unit(&[idx, 1], wei.0);
        }
        sink.word(&[idx, 2], map.len() as u64);
    }

    // [6] native_token: Option<u64>.
    sink.tagged(&[6], scl.native_token.is_some(), |s, q| {
        s.word(q, scl.native_token.unwrap());
    });

    // [7] spot_dusting_opted_out_users: BTreeSet<User>.
    sink.addr_set(&[7], &scl.spot_dusting_opted_out_users);

    // [8] evm_transfer_escrows: UserMap<BTreeMap<u64, Wei>>.
    for (user, inner) in &scl.evm_transfer_escrows {
        sink.put(&[8, 0], &user.0);
        for (&tok, &wei) in inner {
            sink.word(&[8, 1, 0], tok);
            sink.unit(&[8, 1, 1], wei.0);
        }
        sink.word(&[8, 1, 2], inner.len() as u64);
    }
    sink.word(&[8, 2], scl.evm_transfer_escrows.len() as u64);

    // [9] eec: (u64, DateTime).
    sink.word(&[9, 0], scl.eec.n);
    sink.clock(&[9, 1], scl.eec.time);

    // [10] eebl: Option<EvmEscrowLimits> (0x4306170: [0] = n, [1] = m).
    sink.tagged(&[10], scl.eebl.is_some(), |s, q| {
        let lim = scl.eebl.as_ref().unwrap();
        s.word(&path_at(q, 0), lim.n);
        s.word(&path_at(q, 1), lim.m.0.get());
    });

    // [11] token_to_pending_evm_contract: BTreeMap<u64, EvmContract>.
    for (&tok, c) in &scl.token_to_pending_evm_contract {
        sink.word(&[11, 0], tok);
        sink.put(&[11, 1, 0], &c.address.0);
        sink.put(&[11, 1, 1], &[c.evm_extra_wei_decimals.0 as u8]);
    }
    sink.word(&[11, 2], scl.token_to_pending_evm_contract.len() as u64);

    // [12] pmr: UserMap<BTreeSet<u64>>.
    for (user, set) in &scl.pmr {
        sink.put(&[12, 0], &user.0);
        sink.u64_set(&[12, 1], set);
    }
    sink.word(&[12, 2], scl.pmr.len() as u64);

    // [13] soh: SettledOutcomeHistory.
    put_soh(&mut sink, &[13], &scl.soh);

    sink.finish()
}

fn margin_mode_disc(mode: MarginMode) -> u64 {
    match mode {
        MarginMode::Normal => 0,
        MarginMode::NoCross => 1,
        MarginMode::StrictIsolated => 2,
    }
}

fn special_disc(s: Special) -> u64 {
    match s {
        Special::UsdtUsdcPx => 0,
        Special::NativePx => 1,
    }
}

fn oracle_kind_disc(k: OracleKind) -> u64 {
    match k {
        OracleKind::Spot => 0,
        OracleKind::Mark => 1,
        OracleKind::ExternalPerp => 2,
    }
}

fn reference_mode_disc(m: ReferenceMode) -> u64 {
    match m {
        ReferenceMode::Enable => 0,
        ReferenceMode::Auto => 1,
        ReferenceMode::Disable => 2,
    }
}

fn deploy_disc(d: Deploy) -> u64 {
    match d {
        Deploy::RegisterAsset => 0,
        Deploy::SetOracle => 1,
        Deploy::InsertMarginTable => 2,
        Deploy::SetFeeRecipient => 3,
        Deploy::HaltTrading => 4,
        Deploy::SetMarginTableIds => 5,
        Deploy::SetOpenInterestCaps => 6,
        Deploy::SetFundingMultipliers => 7,
        Deploy::SetMarginModes => 8,
        Deploy::SetDeployerFees => 9,
        Deploy::SetFundingInterestRates => 10,
        Deploy::DisableDex => 11,
        Deploy::SetPerpAnnotation => 12,
        Deploy::MigrateDexQuoteToken => 13,
        Deploy::SetFundingClamps => 14,
    }
}

fn star_action_disc(s: StarAction) -> u64 {
    match s {
        StarAction::ModifyApproval => 0,
        StarAction::ModifyBackstopLiquidatorApproval => 1,
        StarAction::SetReduceOnly => 2,
        StarAction::Cancel => 3,
        StarAction::CancelAll => 4,
        StarAction::Order => 5,
        StarAction::SendAsset => 6,
        StarAction::SetOracle => 7,
    }
}

fn disabled_state_disc(s: DisabledState) -> u64 {
    match s {
        DisabledState::Na => 0,
        DisabledState::UserDisabled => 1,
        DisabledState::ValidatorDisabled => 2,
        DisabledState::M => 3,
    }
}

fn growth_mode_disc(g: GrowthMode) -> u64 {
    match g {
        GrowthMode::Enabled => 0,
        GrowthMode::Disabled => 1,
        GrowthMode::Blocked => 2,
    }
}

fn put_reference_key(sink: &mut Sink, path: &[u64], key: ReferenceKey) {
    match key {
        ReferenceKey::Special(spec) => {
            sink.byte_enum(&path_at(path, 0), special_disc(spec));
            sink.word(&path_at(path, 3), 0);
        }
        ReferenceKey::Perp(id, kind) => {
            sink.word(&path_at(path, 1), id);
            sink.byte_enum(&path_at(path, 2), oracle_kind_disc(kind));
            sink.word(&path_at(path, 3), 1);
        }
    }
}

fn put_config(sink: &mut Sink, path: &[u64], cfg: &Config) {
    sink.byte_enum(&path_at(path, 0), reference_mode_disc(cfg.mode));
    sink.word(&path_at(path, 1), cfg.n);
    sink.word(&path_at(path, 2), cfg.r.0);
    sink.flag(&path_at(path, 3), cfg.k);
    sink.flag(&path_at(path, 4), cfg.c);
}

fn put_config_change(sink: &mut Sink, path: &[u64], ch: &ConfigChange) {
    sink.tagged(&path_at(path, 0), ch.mode.is_some(), |s, q| {
        s.byte_enum(q, reference_mode_disc(ch.mode.unwrap()));
    });
    sink.tagged(&path_at(path, 1), ch.n.is_some(), |s, q| {
        s.word(q, ch.n.unwrap());
    });
    sink.tagged(&path_at(path, 2), ch.r.is_some(), |s, q| {
        s.word(q, ch.r.unwrap().0);
    });
    sink.tagged(&path_at(path, 3), ch.k.is_some(), |s, q| {
        s.flag(q, ch.k.unwrap());
    });
    sink.tagged(&path_at(path, 4), ch.c.is_some(), |s, q| {
        s.flag(q, ch.c.unwrap());
    });
}

fn put_unit_pair(sink: &mut Sink, path: &[u64], pair: (u64, u64)) {
    let ep = path_at(path, 0);
    sink.unit(&ep, pair.0);
    sink.unit(&ep, pair.1);
    sink.word(&path_at(path, 1), 2);
}

fn put_user_states(sink: &mut Sink, path: &[u64], us: &UserStates) {
    // [0] user_to_state: SeqMap<UserState>.
    let p0 = path_at(path, 0);
    let p0k = path_at(&p0, 0);
    let p0v = path_at(&p0, 1);
    for (user, st) in &us.user_to_state.0 {
        sink.put(&p0k, &user.0);
        sink.unit(&path_at(&p0v, 0), st.balance.0 as u64);

        let p1 = path_at(&p0v, 1);
        let pm = path_at(&p1, 0);
        let pmk = path_at(&pm, 0);
        let pmv = path_at(&pm, 1);
        for (&asset, pos) in &st.positions.positions {
            sink.word(&pmk, asset);
            sink.unit(&path_at(&pmv, 0), pos.size.0 as u64);
            let lp = path_at(&pmv, 1);
            match &pos.leverage {
                Leverage::Cross(raw) => {
                    sink.put(&path_at(&lp, 0), &raw.0.get().to_le_bytes());
                    sink.word(&path_at(&lp, 3), 0);
                }
                Leverage::Isolated(iso) => {
                    sink.put(&path_at(&lp, 1), &iso.leverage.0.get().to_le_bytes());
                    sink.unit(&path_at(&lp, 2), iso.raw_usd.0 as u64);
                    sink.word(&path_at(&lp, 3), 1);
                }
            }
            sink.put(&path_at(&pmv, 2), &pos.table.0.get().to_le_bytes());
            let fp = path_at(&pmv, 3);
            sink.unit(&path_at(&fp, 0), pos.funding.all_time.0 as u64);
            sink.unit(&path_at(&fp, 1), pos.funding.since_open.0 as u64);
            sink.unit(&path_at(&fp, 2), pos.funding.since_change.0 as u64);
            sink.unit(&path_at(&pmv, 4), pos.entry);
        }
        sink.word(&path_at(&pm, 2), st.positions.positions.len() as u64);
        sink.word(&path_at(&p1, 1), st.positions.open);

        let p2 = path_at(&p0v, 2);
        let p2k = path_at(&p2, 0);
        let p2v = path_at(&p2, 1);
        for (&day, vol) in &st.daily {
            sink.packed_date(&p2k, day.packed());
            sink.word(&path_at(&p2v, 0), vol.add);
            sink.word(&path_at(&p2v, 1), vol.cross);
        }
        sink.word(&path_at(&p2, 2), st.daily.len() as u64);

        sink.clock(&path_at(&p0v, 3), st.last_time);
        let p4 = path_at(&p0v, 4);
        sink.word(&path_at(&p4, 0), st.volume.scaled);
        sink.word(&path_at(&p4, 1), st.volume.raw);
        sink.word(&path_at(&p0v, 5), st.r);
    }
    sink.word(&path_at(&p0, 2), us.user_to_state.0.len() as u64);

    // [1] users_with_positions.
    sink.addr_set(&path_at(path, 1), &us.users_with_positions);

    // [2] check_all_users_for_liquidatables.
    sink.flag(&path_at(path, 2), us.check_all_users_for_liquidatables);

    // [3] asset_to_oi_szi.
    let p3 = path_at(path, 3);
    let p3k = path_at(&p3, 0);
    let p3v = path_at(&p3, 1);
    for (&asset, &oi) in &us.asset_to_oi_szi {
        sink.word(&p3k, asset);
        sink.unit(&p3v, oi.0 as u64);
    }
    sink.word(&path_at(&p3, 2), us.asset_to_oi_szi.len() as u64);

    // [4] open_order_tracker: 1-child wrapper [4, 0] around user_to_data.
    let p4 = path_at(&path_at(path, 4), 0);
    let p4k = path_at(&p4, 0);
    let p4v = path_at(&p4, 1);
    for (user, uo) in &us.open_order_tracker.user_to_data.0 {
        sink.put(&p4k, &user.0);
        sink.unit(&path_at(&p4v, 0), uo.e);
        let am = path_at(&p4v, 1);
        let amk = path_at(&am, 0);
        let amv = path_at(&am, 1);
        for (asset, ao) in &uo.assets.0 {
            sink.word(&amk, *asset);
            put_unit_pair(sink, &path_at(&amv, 0), ao.notionals);
            put_unit_pair(sink, &path_at(&amv, 1), ao.sizes);
            sink.unit(&path_at(&amv, 2), ao.position.0 as u64);
            sink.unit(&path_at(&amv, 3), ao.price.0.get());
            sink.put(&path_at(&amv, 4), &ao.leverage.0.get().to_le_bytes());
        }
        sink.word(&path_at(&am, 2), uo.assets.0.len() as u64);
    }
    sink.word(
        &path_at(&p4, 2),
        us.open_order_tracker.user_to_data.0.len() as u64,
    );

    // [5] ar: BTreeSet<User>.
    sink.addr_set(&path_at(path, 5), &us.ar);
}

fn put_oracle(sink: &mut Sink, path: &[u64], orc: &Oracle) {
    // [0] prices: Vec<[OraclePx; 3]>.
    let p0 = path_at(path, 0);
    let p0e = path_at(&p0, 0);
    let ip = path_at(&p0e, 0);
    for tri in &orc.prices {
        for px in tri {
            sink.clock(&path_at(&ip, 0), px.last_update_time);
            sink.unit(&path_at(&ip, 1), px.px.0.get());
            sink.unit(&path_at(&ip, 2), px.daily_px.0.get());
        }
        sink.word(&path_at(&p0e, 1), 3);
    }
    sink.word(&path_at(&p0, 1), orc.prices.len() as u64);

    // [1] err_dur_guard.
    put_err_dur_guard(sink, &path_at(path, 1), &orc.err_dur_guard.0);

    // [2] reference: ReferenceOracle.
    let p2 = path_at(path, 2);
    let p20 = path_at(&p2, 0);
    let p20k = path_at(&p20, 0);
    let p20v = path_at(&p20, 1);
    for (&key, med) in &orc.reference.medians {
        put_reference_key(sink, &p20k, key);
        let vm = path_at(&p20v, 0);
        let vmk = path_at(&vm, 0);
        let vmv = path_at(&vm, 1);
        for (user, lp) in &med.values {
            sink.put(&vmk, &user.0);
            sink.clock(&path_at(&vmv, 0), lp.time);
            sink.unit(&path_at(&vmv, 1), lp.price.0.get());
        }
        sink.word(&path_at(&vm, 2), med.values.len() as u64);
        sink.tagged(&path_at(&p20v, 1), med.median.is_some(), |s, q| {
            s.unit(q, med.median.unwrap().0.get());
        });
        put_bucket_guard(sink, &path_at(&p20v, 2), &med.bucket);
    }
    sink.word(&path_at(&p20, 2), orc.reference.medians.len() as u64);

    let p21 = path_at(&p2, 1);
    let p21k = path_at(&p21, 0);
    let p21v = path_at(&p21, 1);
    for (user, &dt) in &orc.reference.user_times {
        sink.put(&p21k, &user.0);
        sink.clock(&p21v, dt);
    }
    sink.word(&path_at(&p21, 2), orc.reference.user_times.len() as u64);

    let p22 = path_at(&p2, 2);
    put_config(sink, &path_at(&p22, 0), &orc.reference.configs.default);
    let p221 = path_at(&p22, 1);
    let p221k = path_at(&p221, 0);
    let p221v = path_at(&p221, 1);
    for (&key, ch) in &orc.reference.configs.changes {
        put_reference_key(sink, &p221k, key);
        put_config_change(sink, &p221v, ch);
    }
    sink.word(
        &path_at(&p221, 2),
        orc.reference.configs.changes.len() as u64,
    );

    let p23 = path_at(&p2, 3);
    let p23k = path_at(&p23, 0);
    let p23v = path_at(&p23, 1);
    for (&key, g) in &orc.reference.pxdg {
        put_reference_key(sink, &p23k, key);
        put_err_dur_guard(sink, &p23v, &g.0);
    }
    sink.word(&path_at(&p23, 2), orc.reference.pxdg.len() as u64);

    // [3] msoe: MidToSpot.
    let p3 = path_at(path, 3);
    let p30 = path_at(&p3, 0);
    let p30k = path_at(&p30, 0);
    let p30v = path_at(&p30, 1);
    for (&asset, ema) in &orc.msoe.ema {
        sink.word(&p30k, asset);
        put_deterministic_ema(sink, &p30v, ema);
    }
    sink.word(&path_at(&p30, 2), orc.msoe.ema.len() as u64);
    put_err_dur_guard(sink, &path_at(&p3, 1), &orc.msoe.guard.0);

    // [4] lmpe: BTreeMap<u64, DeterministicEma>.
    let p4 = path_at(path, 4);
    let p4k = path_at(&p4, 0);
    let p4v = path_at(&p4, 1);
    for (&asset, ema) in &orc.lmpe {
        sink.word(&p4k, asset);
        put_deterministic_ema(sink, &p4v, ema);
    }
    sink.word(&path_at(&p4, 2), orc.lmpe.len() as u64);

    // [5] psro: BTreeMap<u64, u64>.
    let p5 = path_at(path, 5);
    let p5k = path_at(&p5, 0);
    let p5v = path_at(&p5, 1);
    for (&asset, &val) in &orc.psro {
        sink.word(&p5k, asset);
        sink.word(&p5v, val);
    }
    sink.word(&path_at(&p5, 2), orc.psro.len() as u64);

    // [6] pmpo, [7] pmep: BTreeMap<u64, Px>.
    for (idx, map) in [(6u64, &orc.pmpo), (7, &orc.pmep)] {
        let pm = path_at(path, idx);
        let pmk = path_at(&pm, 0);
        let pmv = path_at(&pm, 1);
        for (&asset, px) in map {
            sink.word(&pmk, asset);
            sink.unit(&pmv, px.0.get());
        }
        sink.word(&path_at(&pm, 2), map.len() as u64);
    }

    // [8] mpcg: BTreeMap<ReferenceKey, ErrorGuard>.
    let p8 = path_at(path, 8);
    let p8k = path_at(&p8, 0);
    let p8v = path_at(&p8, 1);
    for (&key, g) in &orc.mpcg {
        put_reference_key(sink, &p8k, key);
        put_err_dur_guard(sink, &p8v, &g.0);
    }
    sink.word(&path_at(&p8, 2), orc.mpcg.len() as u64);
}

fn put_moh(sink: &mut Sink, path: &[u64], moh: &MainOrHip3) {
    match moh {
        MainOrHip3::Main(main) => {
            let p0 = path_at(path, 0);
            let p0k = path_at(&p0, 0);
            let p0v = path_at(&p0, 1);
            for (&asset, &oi) in &main.asset_to_recent_oi {
                sink.word(&p0k, asset);
                sink.unit(&p0v, oi.0 as u64);
            }
            sink.word(&path_at(&p0, 2), main.asset_to_recent_oi.len() as u64);

            let p1 = path_at(path, 1);
            let p1k = path_at(&p1, 0);
            let p1v = path_at(&p1, 1);
            for (&asset, &cap) in &main.override_max_oi_per_second {
                sink.word(&p1k, asset);
                sink.unit(&p1v, cap);
            }
            sink.word(
                &path_at(&p1, 2),
                main.override_max_oi_per_second.len() as u64,
            );

            put_bucket_guard(sink, &path_at(path, 2), &main.reset_recent_oi_bucket_guard);
            sink.u64_set(&path_at(path, 3), &main.assets_at_open_interest_cap);
            sink.word(&path_at(path, 10), 0);
        }
        MainOrHip3::Hip3(hip) => {
            // [4] limits (0x44e7560: 6 qwords in source order).
            let p4 = path_at(path, 4);
            let lim = &hip.limits.0;
            for (ci, val) in [
                (0u64, lim.total_oi_cap2),
                (1, lim.oi_sz_cap_per_perp),
                (2, lim.max_transfer_ntl2),
                (3, lim.max_under_initial_margin_transfer_ntl2),
                (4, lim.daily_px_range.get()),
                (5, lim.max_n_users_with_positions),
            ] {
                sink.word(&path_at(&p4, ci), val);
            }

            // [5] schema (Box<0xb0 B>, 0x3b84b90).
            let p5 = path_at(path, 5);
            sink.string(&path_at(&p5, 0), &hip.schema.name);
            sink.string(&path_at(&p5, 1), &hip.schema.full_name);
            sink.put(&path_at(&p5, 2), &hip.schema.deployer.0);
            sink.tagged(
                &path_at(&p5, 3),
                hip.schema.oracle_updater.is_some(),
                |s, q| s.put(q, &hip.schema.oracle_updater.unwrap().0),
            );
            sink.tagged(
                &path_at(&p5, 4),
                hip.schema.fee_recipient.is_some(),
                |s, q| s.put(q, &hip.schema.fee_recipient.unwrap().0),
            );
            let oi = path_at(&p5, 5);
            let oik = path_at(&oi, 0);
            let oiv = path_at(&oi, 1);
            for (&asset, &cap) in &hip.schema.asset_to_oi_cap {
                sink.word(&oik, asset);
                sink.unit(&oiv, cap);
            }
            sink.word(&path_at(&oi, 2), hip.schema.asset_to_oi_cap.len() as u64);

            let sd = path_at(&p5, 6);
            let sdk = path_at(&sd, 0);
            let sdv = path_at(&sd, 1);
            for (&act, users) in &hip.schema.sub_deployers {
                match act {
                    Action::Ordinary(d) => {
                        sink.word(&path_at(&sdk, 1), deploy_disc(d));
                    }
                    Action::Star(st) => {
                        sink.byte_enum(&path_at(&sdk, 0), star_action_disc(st));
                        sink.word(&path_at(&sdk, 1), 15);
                    }
                }
                sink.addr_set(&sdv, users);
            }
            sink.word(&path_at(&sd, 2), hip.schema.sub_deployers.len() as u64);

            // [6] state (0x44e66c0).
            let p6 = path_at(path, 6);
            sink.clock(&path_at(&p6, 0), hip.state.last_settlement_time);
            sink.clock(&path_at(&p6, 1), hip.state.deploy_time);
            sink.word(&path_at(&p6, 2), hip.state.n_reserve_deployments_used);
            sink.byte_enum(
                &path_at(&p6, 3),
                disabled_state_disc(hip.state.disabled_state),
            );
            sink.flag(&path_at(&p6, 4), hip.state.m);

            // [7] backstop (1-child wrapper [7, 0] around deposits).
            let p7 = path_at(&path_at(path, 7), 0);
            let p7k = path_at(&p7, 0);
            let p7v = path_at(&p7, 1);
            for (user, dep) in &hip.backstop.deposits.0 {
                sink.put(&p7k, &user.0);
                sink.unit(&p7v, *dep);
            }
            sink.word(&path_at(&p7, 2), hip.backstop.deposits.0.len() as u64);

            // [8] star: Option<StarState> (0x4512df0).
            sink.tagged(&path_at(path, 8), hip.star.is_some(), |s, q| {
                let star = hip.star.as_ref().unwrap();
                let m0 = path_at(q, 0);
                let m0k = path_at(&m0, 0);
                let m0v = path_at(&m0, 1);
                for (user, appr) in &star.approved {
                    s.put(&m0k, &user.0);
                    s.tagged(&m0v, appr.is_some(), |s, aq| {
                        let a = appr.as_ref().unwrap();
                        s.flag(&path_at(aq, 0), a.r);
                        s.flag(&path_at(aq, 1), a.b);
                    });
                }
                s.word(&path_at(&m0, 2), star.approved.len() as u64);

                let m1 = path_at(q, 1);
                let m1k = path_at(&m1, 0);
                let m1v = path_at(&m1, 1);
                for (&k, &v) in &star.mes {
                    s.word(&m1k, k);
                    s.word(&m1v, v);
                }
                s.word(&path_at(&m1, 2), star.mes.len() as u64);
            });

            // [9] fees: SeqMap<FeeState, u64> (0x46a2f50).
            let p9 = path_at(path, 9);
            let p9k = path_at(&p9, 0);
            let p9v = path_at(&p9, 1);
            for (asset, fs) in &hip.fees.0 {
                sink.word(&p9k, *asset);
                let f0 = path_at(&p9v, 0);
                sink.word(&path_at(&f0, 0), fs.fee.scale.0);
                sink.byte_enum(&path_at(&f0, 1), growth_mode_disc(fs.fee.growth));
                opt_clock(sink, &path_at(&p9v, 1), fs.last_change);
            }
            sink.word(&path_at(&p9, 2), hip.fees.0.len() as u64);

            sink.word(&path_at(path, 10), 1);
        }
    }
}

/// Locus child 1 `cls` (`Clearinghouses`, `#115` `0x43cfeb0 -> 0x3d67690`).
pub(super) fn project_locus_cls(cls: &Clearinghouses) -> Node {
    let mut sink = Sink::default();
    for ch in &cls.0 {
        // [0, 0] meta: PerpMeta.
        for asset in &ch.meta.universe {
            sink.put(&[0, 0, 0, 0, 0], &[asset.size_decimals.0]);
            sink.string(&[0, 0, 0, 0, 1], &asset.name);
            sink.put(
                &[0, 0, 0, 0, 2],
                &asset.margin_table_id.0.get().to_le_bytes(),
            );
            sink.byte_enum(&[0, 0, 0, 0, 3], margin_mode_disc(asset.margin_mode));
        }
        sink.word(&[0, 0, 0, 1], ch.meta.universe.len() as u64);
        sink.word(&[0, 0, 1], ch.meta.pdi);
        for (&id, table) in &ch.meta.margin_tables {
            sink.put(&[0, 0, 2, 0], &id.0.get().to_le_bytes());
            sink.string(&[0, 0, 2, 1, 0], &table.description);
            let tiers = &table.tiers.0;
            for (i, tier) in tiers.iter().enumerate() {
                sink.unit(&[0, 0, 2, 1, 1, 0], tier.lower_bound);
                sink.put(&[0, 0, 2, 1, 1, 1, 0], &[tier.max_leverage.0.get()]);
                sink.unit(&[0, 0, 2, 1, 1, 1, 1], tier.maintenance_deduction);
                let upper = tiers.get(i + 1).map(|next| next.lower_bound);
                sink.tagged(&[0, 0, 2, 1, 1, 1, 2], upper.is_some(), |s, q| {
                    s.unit(q, upper.unwrap());
                });
            }
            sink.word(&[0, 0, 2, 1, 1, 2], tiers.len() as u64);
            sink.word(&[0, 0, 2, 1, 2], table.collateral_token);
        }
        sink.word(&[0, 0, 2, 2], ch.meta.margin_tables.len() as u64);
        sink.word(&[0, 0, 3], ch.meta.collateral_token);
        sink.string(&[0, 0, 4], &ch.meta.collateral_token_name);

        // [0, 1] user_states.
        put_user_states(&mut sink, &[0, 1], &ch.user_states);

        // [0, 2] oracle.
        put_oracle(&mut sink, &[0, 2], &ch.oracle);

        // [0, 3], [0, 4], [0, 6], [0, 7], [0, 18]: units.
        sink.unit(&[0, 3], ch.total_net_deposit.0 as u64);
        sink.unit(&[0, 4], ch.total_non_bridge_deposit);
        sink.flag(&[0, 5], ch.perform_auto_deleveraging);
        sink.unit(&[0, 6], ch.adl_shortfall_remaining);
        sink.unit(&[0, 7], ch.bridge2_withdraw_fee);

        // [0, 8] daily_exchange_scaled_and_raw_vlms.
        for (&day, vol) in &ch.daily_exchange_scaled_and_raw_vlms {
            sink.packed_date(&[0, 8, 0], day.packed());
            sink.word(&[0, 8, 1, 0], vol.scaled);
            sink.word(&[0, 8, 1, 1], vol.raw);
        }
        sink.word(
            &[0, 8, 2],
            ch.daily_exchange_scaled_and_raw_vlms.len() as u64,
        );

        // [0, 9] halted_assets.
        sink.u64_set(&[0, 9], &ch.halted_assets);

        // [0, 10], [0, 15], [0, 16]: BTreeMap<u64, Float>.
        for (idx, map) in [
            (10u64, &ch.override_max_signed_distances_from_oracle),
            (15, &ch.isolated_external),
            (16, &ch.isolated_oracle),
        ] {
            for (&asset, &dist) in map {
                sink.word(&[0, idx, 0], asset);
                sink.word(&[0, idx, 1], dist.0);
            }
            sink.word(&[0, idx, 2], map.len() as u64);
        }

        // [0, 11] max_withdraw_leverage.
        sink.put(&[0, 11], &[ch.max_withdraw_leverage.0.get()]);

        // [0, 12], [0, 13] clocks.
        sink.clock(&[0, 12], ch.last_set_global_time);
        sink.clock(&[0, 13], ch.lnsgt);

        // [0, 14] usdc_ntl_scale.
        sink.word(&[0, 14], ch.usdc_ntl_scale.0.0);

        // [0, 17] moh.
        put_moh(&mut sink, &[0, 17], &ch.moh);

        // [0, 18] znfn.
        sink.unit(&[0, 18], ch.znfn);
    }
    sink.word(&[1], cls.0.len() as u64);
    sink.finish()
}
