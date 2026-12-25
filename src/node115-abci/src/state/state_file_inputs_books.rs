//! Root-input projections for order-book Exchange slots:
//! - Slot 2 `spot_books` (`Books`, `#115` `0x5967d80 -> 0x5aba6e0 -> 0x5968690`)
//! - Slot 1 `perp_dexs` (`PerpDexs`, `#115` `0x3ac0` + shared `Book` layout)

use std::collections::BTreeMap;

use super::{
    named_checkpoint_typed::{
        exchange::{Side, TwapSchedule, TwapTracker},
        perp::{Annotation, FundingTracker, Perp, PerpDexs},
        spot::{
            Book, BookOrder, Books, Description, Entry, Level, OrderCore, Retrace, Tif, TpSl,
            Untriggered,
        },
    },
    state_file_inputs::{Sink, path_at},
};
use crate::abci_hash::ReductionNode as Node;

fn join(base: &[u64], tail: &[u64]) -> Vec<u64> {
    let mut out = Vec::with_capacity(base.len() + tail.len());
    out.extend_from_slice(base);
    out.extend_from_slice(tail);
    out
}

fn opt_u64(sink: &mut Sink, path: &[u64], val: Option<u64>) {
    sink.tagged(path, val.is_some(), |s, q| s.word(q, val.unwrap()));
}

fn opt_unit_u64(sink: &mut Sink, path: &[u64], val: Option<u64>) {
    sink.tagged(path, val.is_some(), |s, q| s.unit(q, val.unwrap()));
}

fn side_disc(side: Side) -> u64 {
    // #115 Side::Bid ("B") = 0, Side::Ask ("A") = 1 (verified in live #115 memory).
    match side {
        Side::B => 0,
        Side::A => 1,
    }
}

fn tif_disc(tif: Tif) -> u64 {
    // #115 .data.rel.ro 0x64328c8: Alo=0, Ioc=1, Gtc=2, FrontendMarket=3, LiquidationMarket=4.
    match tif {
        Tif::Alo => 0,
        Tif::Ioc => 1,
        Tif::Gtc => 2,
        Tif::FrontendMarket => 3,
        Tif::LiquidationMarket => 4,
    }
}

fn tpsl_disc(tpsl: TpSl) -> u64 {
    // #115 .data.rel.ro 0x64b7cf8 + live #115 memory: TakeProfit ("tp")=0, StopLoss ("sl")=1.
    match tpsl {
        TpSl::TakeProfit => 0,
        TpSl::StopLoss => 1,
    }
}

fn emit_order_core(sink: &mut Sink, base: &[u64], core: &OrderCore) {
    // Shared 184-byte OrderCore visitor `0x52071c0` (9 children 0..=8).
    sink.word(&path_at(base, 0), core.timestamp);
    opt_unit_u64(sink, &path_at(base, 1), core.sz.map(|s| s.0));
    sink.flag(&path_at(base, 2), core.reduce_only);

    // [3] Relationships: [0] Vec<u64> children, [1] Option<u64> parent, [2] Option<u64> sibling.
    let rel = path_at(base, 3);
    let rel_children = path_at(&rel, 0);
    let rc_vals = path_at(&rel_children, 0);
    for &child in &core.relationships.children {
        sink.word(&rc_vals, child);
    }
    sink.word(&path_at(&rel_children, 1), core.relationships.children.len() as u64);
    opt_u64(sink, &path_at(&rel, 1), core.relationships.parent);
    opt_u64(sink, &path_at(&rel, 2), core.relationships.sibling);

    // [4] Description (11-arm enum 0..=10, #115 0x648aad8; arm 9 TwapSlice(u64) has payload).
    let desc = path_at(base, 4);
    let tag = match core.description {
        Description::Limit => 0,
        Description::Market => 1,
        Description::TakeProfitMarket => 2,
        Description::TakeProfitLimit => 3,
        Description::StopMarket => 4,
        Description::StopLimit => 5,
        Description::CloseForVaultWithdrawal => 6,
        Description::SpotDustConversion => 7,
        Description::BorrowLendLiquidation => 8,
        Description::TwapSlice(id) => {
            sink.word(&path_at(&desc, 0), id);
            9
        }
        Description::TrailingStopMarket => 10,
    };
    sink.word(&path_at(&desc, 1), tag);

    // [5] Option<Cloid>: 16-byte big-endian display order (verified in live #115 heap).
    sink.tagged(&path_at(base, 5), core.cloid.is_some(), |s, q| {
        s.put(q, &core.cloid.unwrap().0);
    });

    // [6] Option<Builder>: [0] builder (20B), [1] fee (u64), [2] Vec<BuilderShare>.
    sink.tagged(&path_at(base, 6), core.builder.is_some(), |s, q| {
        let b = core.builder.as_ref().unwrap();
        s.put(&path_at(q, 0), &b.builder.0);
        s.word(&path_at(q, 1), b.fee);
        let sh = path_at(q, 2);
        let sh_vals = path_at(&sh, 0);
        for share in &b.shares {
            s.put(&path_at(&sh_vals, 0), &share.builder.0);
            s.word(&path_at(&sh_vals, 1), share.share);
        }
        s.word(&path_at(&sh, 1), b.shares.len() as u64);
    });

    // [7] Side bit_enum (wrapped in single-child group), [8] limit_px (with_unit).
    sink.byte_enum(&path_at(base, 7), side_disc(core.side));
    sink.unit(&path_at(base, 8), core.limit_px.0.get());
}

fn emit_book_order(sink: &mut Sink, base: &[u64], ord: &BookOrder) {
    // Occupied BookOrder visitor `0x5206e20` (10 children 0..=9).
    opt_u64(sink, &path_at(base, 0), ord.prev_key);
    opt_u64(sink, &path_at(base, 1), ord.next_key);
    sink.flag(&path_at(base, 2), ord.is_position_tpsl);
    sink.unit(&path_at(base, 3), ord.resting_sz.0);
    sink.unit(&path_at(base, 4), ord.orig_sz.0);
    sink.tagged(&path_at(base, 5), ord.priority_rate.is_some(), |s, q| {
        s.put(q, &ord.priority_rate.unwrap().0.to_le_bytes());
    });
    sink.put(&path_at(base, 6), &ord.user.0);
    sink.tagged(&path_at(base, 7), ord.tif.is_some(), |s, q| {
        s.byte_enum(q, tif_disc(ord.tif.unwrap()));
    });
    emit_order_core(sink, &path_at(base, 8), &ord.core);
    sink.word(&path_at(base, 9), ord.oid);
}

fn emit_level(sink: &mut Sink, base: &[u64], level: &Level) {
    // Level visitor (6 children 0..=5).
    opt_u64(sink, &path_at(base, 0), level.first);
    opt_u64(sink, &path_at(base, 1), level.last);

    // [2] priorities: BTreeMap<PriorityKey, u64> (keys are [rate(4B), oid(8B)]).
    let p_map = path_at(base, 2);
    let p_keys = path_at(&p_map, 0);
    let p_vals = path_at(&p_map, 1);
    for (pk, &v) in &level.priorities {
        sink.put(&path_at(&p_keys, 0), &pk.rate.0.to_le_bytes());
        sink.word(&path_at(&p_keys, 1), pk.oid);
        sink.word(&p_vals, v);
    }
    sink.word(&path_at(&p_map, 2), level.priorities.len() as u64);

    // [3] queue: Vec<PriorityEntry> ([0] times, [1] pair([rate(4B), oid(8B)])).
    let q_list = path_at(base, 3);
    let q_items = path_at(&q_list, 0);
    let q_times = path_at(&q_items, 0);
    let q_pairs = path_at(&q_items, 1);
    for entry in &level.queue {
        sink.clock(&q_times, entry.time);
        sink.put(&path_at(&q_pairs, 0), &entry.key.rate.0.to_le_bytes());
        sink.word(&path_at(&q_pairs, 1), entry.key.oid);
    }
    sink.word(&path_at(&q_list, 1), level.queue.len() as u64);

    // [4] z: Option<u64>.
    opt_u64(sink, &path_at(base, 4), level.z);

    // [5] summary: [with_unit(size), count].
    let sum = path_at(base, 5);
    sink.unit(&path_at(&sum, 0), level.summary.size.0);
    sink.word(&path_at(&sum, 1), level.summary.count);
}

fn emit_untriggered(sink: &mut Sink, base: &[u64], untr: &Untriggered) {
    // 216-byte Untriggered visitor `0x59d7fe0` ([0] Trigger, [1] Trailing, [2] tag 0/1).
    match untr {
        Untriggered::Trigger(tr) => {
            let p0 = path_at(base, 0);
            emit_order_core(sink, &path_at(&p0, 0), &tr.core);
            let tail = path_at(&p0, 1);
            sink.flag(&path_at(&tail, 0), tr.trigger.is_market);
            sink.unit(&path_at(&tail, 1), tr.trigger.trigger_px.0.get());
            sink.byte_enum(&path_at(&tail, 2), tpsl_disc(tr.trigger.tpsl));
            sink.word(&path_at(base, 2), 0);
        }
        Untriggered::Trailing(ts) => {
            let p1 = path_at(base, 1);
            opt_unit_u64(sink, &path_at(&p1, 0), ts.a.map(|px| px.0.get()));
            opt_unit_u64(sink, &path_at(&p1, 1), ts.b.map(|px| px.0.get()));
            emit_order_core(sink, &path_at(&p1, 2), &ts.core);
            let ret = path_at(&p1, 3);
            match ts.retrace {
                Retrace::Pct(v) => {
                    sink.word(&path_at(&ret, 0), v);
                    sink.word(&path_at(&ret, 2), 0);
                }
                Retrace::Px(px) => {
                    sink.unit(&path_at(&ret, 1), px.0.get());
                    sink.word(&path_at(&ret, 2), 1);
                }
            }
            sink.word(&path_at(base, 2), 1);
        }
    }
}

fn emit_book(sink: &mut Sink, base: &[u64], book: &Book) {
    // [0] halfs: [Half; 2] -> group([Some(group([Some(map)])), twos]).
    let sides_map = join(base, &[0, 0, 0]);
    let lv_keys = path_at(&sides_map, 0);
    let lv_vals = path_at(&sides_map, 1);
    let lv_counts = path_at(&sides_map, 2);
    for half in &book.halfs {
        for (level_key, level) in &half.levels {
            sink.put(&lv_keys, &level_key.0.get().to_le_bytes());
            emit_level(sink, &lv_vals, level);
        }
        sink.word(&lv_counts, half.levels.len() as u64);
    }
    sink.word(&join(base, &[0, 1]), 2);

    // [1] oid_to_key: SeqMap<u64, u64>.
    let p1 = path_at(base, 1);
    for &(oid, key) in &book.oid_to_key.0 {
        sink.word(&path_at(&p1, 0), oid);
        sink.word(&path_at(&p1, 1), key);
    }
    sink.word(&path_at(&p1, 2), book.oid_to_key.0.len() as u64);

    // [2] cloid_tracker: group([Some(user_trackers)]).
    let ct = join(base, &[2, 0]);
    let ct_keys = path_at(&ct, 0);
    let ct_vals = path_at(&ct, 1);
    let ct_a = path_at(&ct_vals, 0);
    let ct_b = path_at(&ct_vals, 1);
    for (user, ut) in &book.cloid_tracker.user_trackers.0 {
        sink.put(&ct_keys, &user.0);
        for &(oid, cloid) in &ut.oid_to_cloid.0 {
            sink.word(&path_at(&ct_a, 0), oid);
            sink.put(&path_at(&ct_a, 1), &cloid.0);
        }
        sink.word(&path_at(&ct_a, 2), ut.oid_to_cloid.0.len() as u64);
        for &(cloid, oid) in &ut.cloid_to_oid.0 {
            sink.put(&path_at(&ct_b, 0), &cloid.0);
            sink.word(&path_at(&ct_b, 1), oid);
        }
        sink.word(&path_at(&ct_b, 2), ut.cloid_to_oid.0.len() as u64);
    }
    sink.word(&path_at(&ct, 2), book.cloid_tracker.user_trackers.0.len() as u64);

    // [3] bod: BookOrders -> [[entries, entries.len()], len, next].
    let bod = path_at(base, 3);
    let hist = path_at(&bod, 0);
    let hist_vals = path_at(&hist, 0);
    for entry in &book.bod.entries {
        match entry {
            Entry::Vacant(v) => {
                sink.word(&path_at(&hist_vals, 0), *v);
                sink.word(&path_at(&hist_vals, 2), 0);
            }
            Entry::Occupied(ord) => {
                emit_book_order(sink, &path_at(&hist_vals, 1), ord);
                sink.word(&path_at(&hist_vals, 2), 1);
            }
        }
    }
    sink.word(&path_at(&hist, 1), book.bod.entries.len() as u64);
    sink.word(&path_at(&bod, 1), book.bod.len);
    sink.word(&path_at(&bod, 2), book.bod.next);

    // [4] asset.
    sink.word(&path_at(base, 4), book.asset);

    // [5] user_states: BTreeMap<User, BookUserState>.
    let us_map = path_at(base, 5);
    let us_keys = path_at(&us_map, 0);
    let us_vals = path_at(&us_map, 1);
    let us_set = path_at(&us_vals, 0);
    let us_ro = path_at(&us_vals, 1);
    let us_untr = path_at(&us_vals, 2);
    for (user, state) in &book.user_states {
        sink.put(&us_keys, &user.0);
        sink.u64_set(&us_set, &state.book_order_keys);
        for &oid in &state.reduce_only_oids {
            sink.word(&path_at(&us_ro, 0), oid);
        }
        sink.word(&path_at(&us_ro, 1), state.reduce_only_oids.len() as u64);
        for (&oid, untr) in &state.untriggered {
            sink.word(&path_at(&us_untr, 0), oid);
            emit_untriggered(sink, &path_at(&us_untr, 1), untr);
        }
        sink.word(&path_at(&us_untr, 2), state.untriggered.len() as u64);
    }
    sink.word(&path_at(&us_map, 2), book.user_states.len() as u64);

    // [6] last_trade_px (with_unit), [7] total_sz (with_unit).
    sink.unit(&path_at(base, 6), book.last_trade_px.0.get());
    sink.unit(&path_at(base, 7), book.total_sz.0);
}

/// Slot 2 (`spot_books`): `Vec<Book>` (`#115` `0x5967d80`).
pub(super) fn project_spot_books(books: &Books) -> Node {
    let mut sink = Sink::default();
    for book in &books.0 {
        emit_book(&mut sink, &[0], book);
    }
    sink.word(&[1], books.0.len() as u64);
    sink.finish()
}

fn emit_funding_tracker(sink: &mut Sink, base: &[u64], ft: &FundingTracker) {
    // [0] asset_to_premiums: BTreeMap<Perp, Vec<Float>>.
    let p0 = path_at(base, 0);
    let p0_keys = path_at(&p0, 0);
    let p0_vals = path_at(&p0, 1);
    let p0_floats = path_at(&p0_vals, 0);
    let p0_flens = path_at(&p0_vals, 1);
    for (perp, premiums) in &ft.asset_to_premiums {
        sink.word(&p0_keys, perp.0);
        for &f in premiums {
            sink.word(&p0_floats, f.0);
        }
        sink.word(&p0_flens, premiums.len() as u64);
    }
    sink.word(&path_at(&p0, 2), ft.asset_to_premiums.len() as u64);

    // [1] override_impact_usd: SeqMap<u64, Perp> (with_unit = true).
    let p1 = path_at(base, 1);
    for &(perp, val) in &ft.override_impact_usd.0 {
        sink.word(&path_at(&p1, 0), perp.0);
        sink.unit(&path_at(&p1, 1), val);
    }
    sink.word(&path_at(&p1, 2), ft.override_impact_usd.0.len() as u64);

    // [2] default_clamp, [3] default_impact_usd (with_unit), [4] hl_only_perps, [5] use_binance_formula.
    sink.word(&path_at(base, 2), ft.default_clamp.0);
    sink.unit(&path_at(base, 3), ft.default_impact_usd);
    let p4 = path_at(base, 4);
    for &perp in &ft.hl_only_perps {
        sink.word(&path_at(&p4, 0), perp.0);
    }
    sink.word(&path_at(&p4, 1), ft.hl_only_perps.len() as u64);
    sink.flag(&path_at(base, 5), ft.use_binance_formula);

    // [6] perp_to_funding_multiplier, [7] perp_to_funding_interest_rate, [8] perp_to_funding_clamp.
    for (slot, map) in [
        (6u64, &ft.perp_to_funding_multiplier),
        (7, &ft.perp_to_funding_interest_rate),
        (8, &ft.perp_to_funding_clamp),
    ] {
        let pm = path_at(base, slot);
        for &(perp, f) in &map.0 {
            sink.word(&path_at(&pm, 0), perp.0);
            sink.word(&path_at(&pm, 1), f.0);
        }
        sink.word(&path_at(&pm, 2), map.0.len() as u64);
    }
}

fn emit_perp_twap_schedule(sink: &mut Sink, base: &[u64], s: &TwapSchedule<Perp>) {
    sink.flag(&path_at(base, 0), s.r);
    sink.flag(&path_at(base, 1), s.upper_r);
    sink.word(&path_at(base, 2), s.asset.0);
    sink.byte_enum(&path_at(base, 3), side_disc(s.side));
    sink.unit(&path_at(base, 4), s.size.0);
    sink.word(&path_at(base, 5), s.duration.0);
    opt_unit_u64(sink, &path_at(base, 6), s.sp.map(|px| px.0.get()));
}

fn emit_perp_twap_tracker(sink: &mut Sink, base: &[u64], t: &TwapTracker<Perp>) {
    // [0] running_heap: Vec<TwapHeapKey>.
    let h = path_at(base, 0);
    let h_vals = path_at(&h, 0);
    for item in &t.running_heap.0 {
        sink.clock(&path_at(&h_vals, 0), item.next_slice_time);
        sink.put(&path_at(&h_vals, 1), &item.user.0);
        sink.word(&path_at(&h_vals, 2), item.twap_id);
    }
    sink.word(&path_at(&h, 1), t.running_heap.0.len() as u64);

    // [1] user_to_id_to_state.
    let s_outer = path_at(base, 1);
    let s_inner = path_at(&s_outer, 1);
    let s_rows = path_at(&s_inner, 1);
    for (owner, inner) in &t.user_to_id_to_state {
        sink.put(&path_at(&s_outer, 0), &owner.0);
        for (&id, st) in inner {
            sink.word(&path_at(&s_inner, 0), id);
            sink.put(&path_at(&s_rows, 0), &st.user.0);
            emit_perp_twap_schedule(sink, &path_at(&s_rows, 1), &st.schedule);
            sink.word(&path_at(&s_rows, 2), st.t);
            sink.clock(&path_at(&s_rows, 3), st.next_slice_time);
            sink.unit(&path_at(&s_rows, 4), st.e.0);
            sink.unit(&path_at(&s_rows, 5), st.upper_e.0);
            sink.word(&path_at(&s_rows, 6), st.upper_s);
        }
        sink.word(&path_at(&s_inner, 2), inner.len() as u64);
    }
    sink.word(&path_at(&s_outer, 2), t.user_to_id_to_state.len() as u64);

    // [2] user_to_id_to_waiting.
    let w_outer = path_at(base, 2);
    let w_inner = path_at(&w_outer, 1);
    let w_rows = path_at(&w_inner, 1);
    for (owner, inner) in &t.user_to_id_to_waiting {
        sink.put(&path_at(&w_outer, 0), &owner.0);
        for (&id, wt) in inner {
            sink.word(&path_at(&w_inner, 0), id);
            sink.put(&path_at(&w_rows, 0), &wt.user.0);
            let trig = path_at(&w_rows, 1);
            sink.flag(&path_at(&trig, 0), wt.trigger.a);
            sink.unit(&path_at(&trig, 1), wt.trigger.price.0.get());
            emit_perp_twap_schedule(sink, &path_at(&w_rows, 2), &wt.schedule);
            sink.word(&path_at(&w_rows, 3), wt.upper_t);
        }
        sink.word(&path_at(&w_inner, 2), inner.len() as u64);
    }
    sink.word(&path_at(&w_outer, 2), t.user_to_id_to_waiting.len() as u64);
}

fn emit_perp_annotations(sink: &mut Sink, base: &[u64], notes: &BTreeMap<Perp, Annotation>) {
    let keys = path_at(base, 0);
    let vals = path_at(base, 1);
    let kw_list = path_at(&vals, 4);
    let kw_items = path_at(&kw_list, 0);
    for (perp, ann) in notes {
        sink.word(&keys, perp.0);
        sink.clock(&path_at(&vals, 0), ann.last_update_time);
        sink.string(&path_at(&vals, 1), &ann.category);
        sink.string(&path_at(&vals, 2), &ann.description);
        sink.tagged(&path_at(&vals, 3), ann.display_name.is_some(), |s, q| {
            s.string(q, ann.display_name.as_deref().unwrap());
        });
        for kw in &ann.keywords {
            sink.string(&kw_items, kw);
        }
        sink.word(&path_at(&kw_list, 1), ann.keywords.len() as u64);
    }
    sink.word(&path_at(base, 2), notes.len() as u64);
}

/// Slot 1 (`perp_dexs`): `Vec<PerpDex>` (`#115` `0x3ac0`).
pub(super) fn project_perp_dexs(dexes: &PerpDexs) -> Node {
    let mut sink = Sink::default();
    for dex in &dexes.0 {
        for book in &dex.books.0 {
            emit_book(&mut sink, &[0, 0, 0], book);
        }
        sink.word(&[0, 0, 1], dex.books.0.len() as u64);
        emit_funding_tracker(&mut sink, &[0, 1], &dex.funding_tracker);
        emit_perp_twap_tracker(&mut sink, &[0, 2], &dex.twap_tracker);
        emit_perp_annotations(&mut sink, &[0, 3], &dex.perp_to_annotation);
    }
    sink.word(&[1], dexes.0.len() as u64);
    sink.finish()
}
