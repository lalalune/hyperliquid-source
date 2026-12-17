// RE-010. The opaque variants model size, alignment and niche bounds only.
#![forbid(unsafe_code)]

#[repr(u16)]
pub enum Failure {
    First = 0,
    Disabled = 146,
    Opaque([u128; 6]) = 417,
}

#[repr(u8)]
pub enum Reply {
    Opaque([u128; 7]),
    Done = 14,
}

#[repr(C)]
pub struct State {
    #[cfg(not(recording))]
    prefix: [u8; 0x42ad],
    #[cfg(recording)]
    prefix: [u8; 0x4e1d],
    enabled: u8,
}

type Account = [u8; 20];

#[inline(never)]
fn downstream(state: &mut State, key: &Account, action: &u8) -> Result<(), Failure> {
    std::hint::black_box((state, key, action));
    std::hint::black_box(Ok(()))
}

pub fn guarded(action: &u8, key: Account, state: &mut State) -> Result<Reply, Failure> {
    match state.enabled {
        0 => Err(Failure::Disabled),
        _ => {
            downstream(state, &key, action)?;
            Ok(Reply::Done)
        }
    }
}
