//! Stand-in for 0x24b7700: the view of the current validators.
use super::{Validators, View};
#[inline(never)]
pub(crate) fn view(v: &Validators) -> View {
    let state = v.0;
    let excluded = state.excluded.clone();
    let active = state.peers.iter().map(|(k, _)| *k).filter(|k| state.current.contains(k)).collect();
    View { excluded, active, height: state.height, enabled: state.enabled }
}
