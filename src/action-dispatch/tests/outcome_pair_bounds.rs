use action_dispatch::{
    checks::TradingState,
    selection::{DispatchError, SelectorState},
};

#[test]
fn selector_market_rejects_out_of_bounds_outcome_spot_pair_index() {
    let mut selector = SelectorState::default();
    selector.outcomes.insert((0, 0), 5);
    let state = TradingState::default(); // state.spot.pairs is empty

    assert_eq!(
        selector.market(&state, 100_000_000),
        Err(DispatchError::Rejected(0x195)),
        "out-of-bounds outcome spot pair index must return Rejected(0x195) rather than panicking"
    );
}
