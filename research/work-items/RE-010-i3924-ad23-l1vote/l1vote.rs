//! RE-010 #3924. Unlinked Rust model of the owned arm-21 handler.
//! The variant layout and clone logic adapt the MIT entry probe in
//! RE-010-node115-validator-l1-vote-match at 40f329ca2a.
use std::mem::{offset_of, size_of, ManuallyDrop};

pub type User = [u8; 20];

// Tags 0x2c and 0x37 are error injections used by the interpreter.
// The endpoints model the layout and the 0x1a2 success niche.
#[repr(u16)]
pub enum Error {
    Other([u128; 6]) = 0,
    Tracker = 0x2c,
    Apply = 0x37,
    VoterLimit = 0x38,
    NotAdmitted = 0x98,
    Last = 0x1a1,
}

/// Payload of variant 5. Its first word holds 13 niche values.
#[cfg_attr(test, derive(Debug, PartialEq))]
pub enum Outcome {
    Data(ManuallyDrop<String>, [u64; 19]),
    V1,
    V2,
    V3,
    V4,
    V5,
    V6,
    V7,
    V8,
    V9,
    V10,
    V11,
    V12,
    V13,
}

#[cfg_attr(test, derive(Debug, PartialEq))]
pub enum Action {
    D(String),
    Q(User, bool),
    C(String, User),
    P(String, bool),
    G(String, bool),
    O(Outcome),
    E {
        token: u32,
        technical_staker: User,
        treasury_staker: User,
        treasury_evm_address: User,
        evm_rebalance_contract: User,
    },
}

/// ThinLTO inlines the string copy into the handler.
mod text {
    /// The slice keeps the capacity equal to the length without a layout check.
    pub fn copy(s: &String) -> String {
        s[..s.len()].to_owned()
    }
}

impl Clone for Action {
    #[inline]
    fn clone(&self) -> Self {
        match self {
            Action::D(s) => Action::D(text::copy(s)),
            Action::Q(u, f) => Action::Q(*u, *f),
            Action::C(t, u) => Action::C(text::copy(t), *u),
            Action::P(s, f) => Action::P(text::copy(s), *f),
            Action::G(s, f) => Action::G(text::copy(s), *f),
            Action::O(o) => Action::O(o.clone()),
            Action::E {
                token,
                technical_staker,
                treasury_staker,
                treasury_evm_address,
                evm_rebalance_contract,
            } => Action::E {
                token: *token,
                technical_staker: *technical_staker,
                treasury_staker: *treasury_staker,
                treasury_evm_address: *treasury_evm_address,
                evm_rebalance_contract: *evm_rebalance_contract,
            },
        }
    }
}

impl Clone for Outcome {
    #[inline(never)]
    fn clone(&self) -> Self {
        match self {
            Self::Data(s, w) => Self::Data(s.clone(), *w),
            Self::V1 => Self::V1,
            Self::V2 => Self::V2,
            Self::V3 => Self::V3,
            Self::V4 => Self::V4,
            Self::V5 => Self::V5,
            Self::V6 => Self::V6,
            Self::V7 => Self::V7,
            Self::V8 => Self::V8,
            Self::V9 => Self::V9,
            Self::V10 => Self::V10,
            Self::V11 => Self::V11,
            Self::V12 => Self::V12,
            Self::V13 => Self::V13,
        }
    }
}

// Only the outer ownership and the nested outcome's size and niches
// are modeled. The provider handles the nested allocation on release.
impl Drop for Outcome {
    #[inline(never)]
    fn drop(&mut self) {
        // SAFETY: only this destructor releases the ManuallyDrop field.
        unsafe { drop_outcome(self) }
    }
}

#[repr(transparent)]
pub struct Owned(ManuallyDrop<Action>);

impl Drop for Owned {
    #[inline(never)]
    fn drop(&mut self) {
        #[cfg(test)]
        cases::dropping_input();
        // SAFETY: the input is borrowed for cloning and never moved out.
        unsafe { ManuallyDrop::drop(&mut self.0) }
    }
}

type Time = [u32; 3];
type Stake = [u64; (0x4058 - 0xd88) / 8];
type Tracker = [u64; 16];

// Only field offsets are claimed. The tracker is an opaque prefix.
#[repr(C)]
pub struct State {
    prefix: [u8; 0x60],
    time: Time,
    #[cfg(recording)]
    recorder: [u8; 0xb70],
    gap: [u8; 0xb9a - 0x6c],
    mode: u8,
    tail: [u8; 0xd88 - 0xb9b],
    stake: Stake,
    tracker: Tracker,
}

const _: () = {
    let shift = if cfg!(recording) { 0xb70 } else { 0 };
    assert!(offset_of!(State, time) == 0x60);
    assert!(offset_of!(State, mode) == 0xb9a + shift);
    assert!(offset_of!(State, stake) == 0xd88 + shift);
    assert!(offset_of!(State, tracker) == 0x4058 + shift);
    assert!(size_of::<Owned>() == 176);
    assert!(size_of::<Outcome>() == 176);
    assert!(size_of::<Option<User>>() == 21);
    assert!(size_of::<Result<bool, Error>>() == 112);
    assert!(size_of::<Result<(), Error>>() == 112);
};

#[cfg(test)]
mod cases;
#[cfg(test)]
use cases::{apply_vote, drop_outcome, lookup, track};

#[cfg(not(test))]
unsafe extern "Rust" {
    fn drop_outcome(value: &mut Outcome);
    safe fn lookup(stake: &Stake, user: &User) -> Option<User>;
    safe fn track(
        tracker: &mut Tracker,
        mode: u8,
        time: Time,
        voter: User,
        vote: Action,
        stake: &Stake,
    ) -> Result<bool, Error>;
    safe fn apply_vote(vote: Action, ctx: &mut State) -> Result<(), Error>;
}

// The three copies have different direct call targets at this boundary.
#[inline(never)]
fn apply(vote: Action, ctx: &mut State) -> Result<(), Error> {
    apply_vote(vote, ctx)
}

#[inline(never)]
#[no_mangle]
pub fn process(ctx: &mut State, user: &User, input: Owned) -> Result<bool, Error> {
    let vote: &Action = &input.0;
    let voter = if matches!(vote, Action::O(_)) {
        *lookup(&ctx.stake, user).as_ref().unwrap_or(user)
    } else {
        *user
    };
    let accepted = track(
        &mut ctx.tracker,
        ctx.mode,
        ctx.time,
        voter,
        vote.clone(),
        &ctx.stake,
    )?;
    if accepted {
        apply(vote.clone(), ctx)?;
        Ok(true)
    } else {
        Ok(false)
    }
}

// The entry supplies an owned clone of its borrowed action. This object
// is never linked to an input provider.
#[cfg(not(test))]
fn main() {
    unsafe extern "Rust" {
        fn input() -> (&'static mut State, &'static User, &'static Action);
    }
    let (ctx, user, action) = unsafe { input() };
    let _ = process(ctx, user, Owned(ManuallyDrop::new(action.clone())));
}

// Vec<u8> cloning and destruction use the allocator ABI below. Native
// fixture tests use the system allocator without this dependency.
#[cfg(not(test))]
mod allocation {
    use std::alloc::{GlobalAlloc, Layout, System};

    struct Alloc;
    #[global_allocator]
    static ALLOC: Alloc = Alloc;
    unsafe extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }

    // SAFETY: the external allocator must supply at least the requested
    // alignment up to min(size, 8) for power-of-two alignments. Both
    // operations choose the same provider from the allocation layout.
    unsafe impl GlobalAlloc for Alloc {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if layout.align() <= 8 && layout.align() <= layout.size() {
                unsafe { _rjem_malloc(layout.size()) }
            } else {
                unsafe { System.alloc(layout) }
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
            if layout.align() <= 8 && layout.align() <= layout.size() {
                unsafe { _rjem_sdallocx(p, layout.size(), 0) }
            } else {
                unsafe { System.dealloc(p, layout) }
            }
        }
    }
}
