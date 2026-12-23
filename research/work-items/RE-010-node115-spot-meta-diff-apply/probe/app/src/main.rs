//! node #115 0x38bbd70 (652 bytes): apply a batch of `Option` diffs to an `L1Map<u64, u64>` held at +0x110 of
//! the spot-meta state (callers 0x2bfa74f, 0x54de32f, 0x54dee2f use l1/src/spot_meta.rs Locations).
//! Field and type names are stand-ins: only the layout and the operations are taken from #115.
pub use jem as _jem;
use l1map::L1Map;

#[repr(C)]
pub struct State {
    pub other: [u64; 34],
    pub map: L1Map<u64, u64>,
}

/// The diffs arrive inside a by-value struct: passing the bare map gives a different `into_iter` prologue.
pub struct Update {
    pub diffs: L1Map<u64, Option<u64>>,
}

impl State {
    pub fn apply(&mut self, update: Update) {
        for (key, value) in update.diffs {
            match value {
                Some(value) => {
                    self.map.insert(key, value);
                }
                None => {
                    self.map.remove(&key);
                }
            }
        }
    }
}

#[unsafe(no_mangle)]
#[inline(never)]
pub fn apply_entry(state: &mut State, update: Update) {
    state.apply(update)
}

fn main() {
    let f: fn(&mut State, Update) = apply_entry;
    std::hint::black_box(f);
}
