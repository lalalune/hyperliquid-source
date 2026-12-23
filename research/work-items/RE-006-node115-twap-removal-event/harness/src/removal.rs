//! A TWAP leaves its tracker: the last display record is pushed as an event together with the reason.
use crate::state::State;
use crate::trace::trace;
use crate::tracker::{SpotTracker, Tracker};
use events::{Event, SpotEvent, Status, TwapEvent, User, View};

/// Perpetual market: 0x2d32de0 and 0x5a17dd0 (short state layout), 0x5a18190 (long state layout).
#[inline(never)]
pub fn finish<S: State>(tracker: &mut Tracker, user: &User, id: u64, status: Status, state: &S, events: &mut Vec<Event>) {
    match tracker.take(*user, id) {
        Ok(twap) => {
            let time = state.time();
            let mut record = |view: View, status: Status| {
                trace("last state");
                events.push(Event::Twap(TwapEvent::new(status, *user, *time, view, id)))
            };
            record(twap.view(&state.clearinghouses().of_asset(twap.asset()).meta), status);
        }
        Err(e) => drop(e),
    }
}

/// Spot market: 0x2d32af0, 0x5a18550 and 0x5a18840. It reads only fields that both state layouts have at the same place.
#[inline(never)]
pub fn finish_spot<S: State>(tracker: &mut SpotTracker, user: &User, id: u64, status: Status, state: &S, events: &mut Vec<SpotEvent>) {
    match tracker.take(*user, id) {
        Ok(twap) => {
            let time = state.time();
            let mut record = |view: View, status: Status| {
                trace("last state");
                events.push(SpotEvent::Twap(TwapEvent::new(status, *user, *time, view, id)))
            };
            record(twap.view(state), status);
        }
        Err(e) => drop(e),
    }
}
