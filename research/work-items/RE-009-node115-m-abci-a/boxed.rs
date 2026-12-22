// SPDX-License-Identifier: MIT
type State = [usize; 3];
pub trait Child {
    fn apply(&self, state: &mut State) -> u8;
    fn initial(&self) -> State;
}

#[repr(transparent)]
struct Field<T, const SLOT: usize>(T);
unsafe extern "Rust" {
    safe fn dispatch(slot: usize, data: *const u8, state: &mut State) -> u8;
    safe fn construct(slot: usize) -> State;
    safe fn process(state: &mut State, groups: &[&[&dyn Child]]) -> u8;
}
impl<T, const SLOT: usize> Child for Field<T, SLOT> {
    fn apply(&self, state: &mut State) -> u8 {
        dispatch(SLOT, std::ptr::from_ref(self).cast(), state)
    }
    fn initial(&self) -> State {
        construct(SLOT)
    }
}

#[repr(C)]
pub struct Payload {
    left: Field<[u64; 3], 0>,
    right: Field<[u64; 3], 0>,
    first_map: Field<[u64; 4], 5>,
    second_map: Field<[u64; 4], 6>,
    tag: Field<[u8; 20], 2>,
    a: Field<[u8; 21], 3>,
    b: Field<[u8; 21], 3>,
}
const _: () = assert!(size_of::<Payload>() == 176);

#[inline(never)]
fn seven(state: &mut State, groups: &[&[&dyn Child]; 7]) -> u8 {
    process(state, groups)
}

#[unsafe(no_mangle)]
pub fn boxed_visit(value: &Box<Payload>, state: &mut State) -> u8 {
    seven(
        state,
        &[
            &[&value.left],
            &[&value.right],
            &[&value.tag],
            &[&value.a],
            &[&value.b],
            &[&value.first_map],
            &[&value.second_map],
        ],
    )
}
