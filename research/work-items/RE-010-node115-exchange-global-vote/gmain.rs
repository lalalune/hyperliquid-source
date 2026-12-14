//! Diagnostic layout only. The downstream call remains opaque.
#![forbid(unsafe_code)]
use gstatic::{Group, Members, OTHER, THREE};
#[inline(never)]
#[track_caller]
fn clear(state: &mut [u8; 0x38], signers: &Group) -> Option<Members> {
    std::hint::black_box((state, signers, std::panic::Location::caller()));
    std::hint::black_box(None)
}
#[inline(never)]
pub fn cleanup(chain: u8, state: &mut [u8; 0x38]) {
    let group = if chain == 3 { &THREE } else { &OTHER };
    let members = group.members.clone();
    clear(
        state,
        &Group {
            members,
            extra: [0; 2],
        },
    );
}
fn main() {
    std::hint::black_box(cleanup as fn(_, _) -> _);
}
