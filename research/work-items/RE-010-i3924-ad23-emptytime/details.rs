//! Value types for inert, owned preflight cases. No wire decoding.
type User = [u8; 20];
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Settings {
    pub cap: u64,
    pub unused: [u64; 3],
    pub min: f64,
    pub default: f64,
    pub max: f64,
    pub floor: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Clone,
    Release,
    Discard,
}

// The action's actual payload layout is outside this preflight. Inert synthetic
// inputs retain its inline size and alignment and expose the helper boundaries.
#[repr(C)]
pub struct Action {
    pub select: fn(&Action, &mut Settings) -> Option<f64>,
    pub observe: fn(Event),
    pub token: [u64; 28],
}

impl Clone for Action {
    #[inline(never)]
    fn clone(&self) -> Self {
        (self.observe)(Event::Clone);
        Self {
            select: self.select,
            observe: self.observe,
            token: self.token,
        }
    }
}
// The Rust ABI boundary has a matching definition in preflight.rs.
// Its callback only observes value disposal in the synthetic tests.
unsafe extern "Rust" {
    safe fn release_preflight_action(action: &mut Action);
}
impl Drop for Action {
    #[inline(always)]
    fn drop(&mut self) {
        release_preflight_action(self)
    }
}
pub struct Row {
    pub action: Action,
    pub user: User,
    pub meta: [u64; 2],
    pub flag: bool,
    pub deadline: Option<u64>,
    pub context: Option<[u8; 32]>,
}
// Keep the Vec<Row> growth specialization in the crate owning Row.
#[inline(never)]
pub fn append(rows: &mut Vec<Row>, v: Row) {
    rows.push(v)
}
