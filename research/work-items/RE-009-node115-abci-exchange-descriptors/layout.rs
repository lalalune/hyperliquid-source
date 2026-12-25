// Appended to a disposable test copy of launch.rs. The field projection
// fixes T even when several members have equal size and alignment.
#[cfg(test)]
#[test]
fn erased_receivers() {
    fn observe<T: Visit + 'static>(
        name: &str,
        offset: usize,
        _: fn(&'static Captures<'static>) -> &'static T,
        value: T,
    ) {
        use std::mem::{align_of, needs_drop, size_of};

        DROPPED_TAGS.store(0, Ordering::Relaxed);
        let receiver: Box<dyn Visit> = Box::new(value);
        let mut output = receiver.create();
        assert_eq!(receiver.visit(&mut output), Ok(()));
        let Node::Leaf(trace) = output else { panic!() };
        assert_eq!(trace.visits, 1);
        drop(receiver);
        let dropped = DROPPED_TAGS.load(Ordering::Relaxed);
        assert_eq!(dropped, if needs_drop::<T>() { 1 << trace.tag } else { 0 });
        println!(
            "FIELD|{name}|{offset}|{}|{}|{}|{dropped}|{}",
            trace.tag,
            size_of::<T>(),
            align_of::<T>(),
            std::any::type_name::<T>()
        );
    }

    macro_rules! project {
        ($($field:ident),* $(,)?) => {
            $(observe(
                stringify!($field),
                std::mem::offset_of!(Captures, $field),
                |c| c.$field,
                tests::Fixture::blank(),
            );)*
        };
    }
    observe(
        "locus",
        std::mem::offset_of!(Captures, locus),
        |c| &c.locus,
        Entry([&0; 16]),
    );
    project! {
        perp_dexs,
        spot_books,
        agent_tracker,
        funding_distribute_guard,
        funding_update_guard,
        sub_account_tracker,
        allowed_liquidators,
        bridge2,
        staking,
        c_staking,
        funding_err_dur_guard,
        max_order_distance_from_anchor,
        scheduled_freeze_height,
        cancel_aggressive_orders_at_open_interest_cap_guard,
        last_hlp_cancel_time,
        post_only_until_time,
        post_only_until_height,
        spot_twap_tracker,
        user_to_display_name,
        book_empty_user_states_pruning_guard,
        user_to_scheduled_cancel,
        hyperliquidity,
        spot_disabled,
        prune_agent_idx,
        max_hlp_withdraw_fraction_per_day,
        hlp_start_of_day_account_value,
        pvs,
        register_token_gas_auction,
        perp_deploy_gas_auction,
        spot_pair_deploy_gas_auction,
        hyper_evm,
        vtg,
        begin_block_logic_guard,
        user_to_evm_state,
        multi_sig_tracker,
        reserve_accumulators,
        partial_liquidation_cooldown,
        evm_enabled,
        validator_l1_vote_tracker,
        staking_link_tracker,
        action_delayer,
        default_hip3_limits,
        hip3_stale_mark_px_guard,
        disabled_precompiles,
        lvt,
        hip3_no_cross,
        initial_usdc_evm_system_balance,
        validator_l1_stream_tracker,
        user_to_evm_to_l1_wei_remaining,
        dex_abstraction_enabled,
        hil,
        oh,
        pt,
        pmi,
        pmn,
        lhvt,
        advt,
        msc,
    }
}
