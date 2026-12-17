//! Node #115, timed arm 75. Only guard::<Fixture> is under comparison.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::hint::black_box;

type User = [u8; 20];

// Layout witnesses for the two result niches. Only Disabled and Unit are named.
#[repr(u16)]
enum ActionError {
    Other([u128; 6]) = 0,
    Disabled = 0x92,
    Last = 0x1a1,
}

#[repr(u8)]
enum Success {
    Other([u128; 7]) = 0,
    Unit = 14,
}

type Response = Result<Success, ActionError>;

#[repr(C)]
struct Timed {
    prefix: [u8; 0x42ad],
    enabled: u8,
}

trait SendToEvm {
    type Payload;
    fn send(state: &mut Timed, user: &User, action: &Self::Payload) -> Result<(), ActionError>;
}

#[inline(never)]
fn guard<S: SendToEvm>(action: &S::Payload, user: User, state: &mut Timed) -> Response {
    if state.enabled == 0 {
        return Err(ActionError::Disabled);
    }
    S::send(state, &user, action)?;
    Ok(Success::Unit)
}

// ABI fixture only. The callback supplies either result. No EVM implementation
// or payload layout is inferred from this wrapper.
struct Fixture;
type Callback = fn(&mut Timed, &User) -> Result<(), ActionError>;

impl SendToEvm for Fixture {
    type Payload = Callback;

    #[inline(never)]
    fn send(state: &mut Timed, user: &User, action: &Callback) -> Result<(), ActionError> {
        action(state, user)
    }
}

fn main() {
    black_box(guard::<Fixture> as fn(&Callback, User, &mut Timed) -> Response);
    black_box(Fixture::send as fn(&mut Timed, &User, &Callback) -> Result<(), ActionError>);
}
