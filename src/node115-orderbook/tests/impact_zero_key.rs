use node115_assets::qtys::{Ntl, OverflowKind, Px, RecordingOverflowSink, Sz};
use node115_orderbook::impact_walk_levels;

#[test]
fn zero_key_contributes_size_before_partial_fill() {
    let mut sink = RecordingOverflowSink::default();
    let levels = [(Px(0), Sz(3)), (Px(10), Sz(4))];
    // Two units bought at ten, plus three units with zero notional.
    assert_eq!(impact_walk_levels(levels, Ntl(29), &mut sink), Some(Px(4)));
    assert_eq!(impact_walk_levels(levels, Ntl(40), &mut sink), Some(Px(5)));
    assert_eq!(impact_walk_levels(levels, Ntl(41), &mut sink), None);
    assert_eq!(impact_walk_levels(levels, Ntl(0), &mut sink), None);
    assert!(sink.events.is_empty());
}

#[test]
fn zero_key_can_saturate_the_fill_count() {
    let mut sink = RecordingOverflowSink::default();
    let levels = [(Px(0), Sz(u64::MAX)), (Px(10), Sz(1))];
    assert_eq!(impact_walk_levels(levels, Ntl(10), &mut sink), None);
    assert_eq!(sink.events, [OverflowKind::UnsignedAdd]);
}
