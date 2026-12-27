//! Application of one block to the engine (node #115, 0x5a04e40 and 0x5a06600).
mod engine;
mod exchange;
mod reply;

use engine::{Applied, Engine, Input};
use exchange::{Timed, Untimed};

/// Callers of the two layouts.
fn apply_compact(engine: &mut Engine<Untimed>, input: Input<'_>) -> Box<Applied> {
    Box::new(engine.apply_block(input))
}

fn apply_compact_again(engine: &mut Engine<Untimed>, input: Input<'_>) -> bool {
    engine.apply_block(input).freeze_changed
}

fn apply_timed(engine: &mut Engine<Timed>, input: Input<'_>) -> Box<Applied> {
    Box::new(engine.apply_block(input))
}

fn apply_timed_again(engine: &mut Engine<Timed>, input: Input<'_>) -> bool {
    engine.apply_block(input).freeze_changed
}

/// Addresses of the callers; everything else stays private to this crate.
pub fn keep() -> [*const (); 4] {
    [apply_compact as _, apply_compact_again as _, apply_timed as _, apply_timed_again as _]
}
