use std::hint::black_box;

#[repr(u64)]
pub enum Choice { First, Second }

#[repr(C)]
pub struct Capture {
    pub choice: Choice,
    pub opaque: [u64; 5],
    pub owner_ref: std::sync::Arc<u64>,
    pub word: u64,
    pub group: [Vec<String>; 30],
    pub other: [u64; 2],
    pub state: Box<State>,
    pub owner: Vec<String>,
    pub rest: [u64; 2],
}

pub struct State(Vec<String>);

impl Drop for State {
    #[inline(never)]
    fn drop(&mut self) { black_box(&mut self.0); }
}
const _: () = assert!(size_of::<Capture>() == 848 && size_of::<Option<Capture>>() == 848);

pub fn wide(c: Capture) -> impl FnOnce() -> Box<State> {
    move || take(c)
}

#[inline(never)]
fn take(c: Capture) -> Box<State> {
    black_box(c).state
}
