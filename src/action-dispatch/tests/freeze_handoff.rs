//! #115 shared admission return to the central caller's error converter.
use action_dispatch::{
    aliases::{AliasTable, Overrides},
    checks::TradingState,
    reply::static_error_reply,
    selection::{ActionView, Admission, DispatchError, SelectorState},
};
use std::collections::{BTreeMap, BTreeSet};

#[test]
fn resolved_spot_freeze_reaches_flagged_display() {
    let original = [1; 20];
    let intermediate = [2; 20];
    let effective = [3; 20];
    let mut state = TradingState::default();
    state.spot.pairs.push([0, 1]);
    state.spot.frozen = vec![None, Some(BTreeSet::from([effective]))];
    let overrides = BTreeMap::from([(original, intermediate), (intermediate, effective)]);
    let mut admission = Admission {
        overrides: Overrides::Tree(&overrides),
        aliases: AliasTable {
            rows: &[],
            controls: &[],
            buckets: &[],
            seeds: [0; 2],
        },
        restricted: &BTreeSet::new(),
        selector: &SelectorState::default(),
        state: &mut state,
        accounts: &mut Default::default(),
    };
    // Arm 35 takes the reducing path. Arm 37 does not.
    for arm in [35u64, 37] {
        let mut bytes = [0; 160];
        bytes[..8].copy_from_slice(&(0x86 + arm).to_le_bytes());
        bytes[16..20].copy_from_slice(&10_000u32.to_le_bytes());
        let action = ActionView::inline(&bytes);
        admission.state.spot.frozen[1] = Some(BTreeSet::from([effective]));
        let Err(DispatchError::Rejected(tag)) =
            admission.admit(&action, original, |_, _| unreachable!())
        else {
            panic!("expected freeze rejection");
        };
        assert_eq!(tag, 0x16e);
        for flag in [0, 1, 255] {
            let reply = static_error_reply(tag, flag).unwrap();
            assert_eq!(reply.text, "User actions frozen for token");
            assert_eq!(reply.forces_static_config, flag != 0);
        }
        admission.state.spot.frozen[1] = Some(BTreeSet::from([original, intermediate]));
        assert_eq!(
            admission.admit(&action, original, |_, _| unreachable!()),
            Ok(effective)
        );
    }
}
