// The two refusal tags follow the two earlier worker layout packets.
// Bypass and the owned input are local controls for this partial model.
#[repr(u8)]
pub enum Change {
    Text(Eip7702DecodeError),
    Account([u8; 20]),
    Success,
}

#[repr(u8)]
pub enum Response {
    Bypass,
    Account([u8; 20]) = 0x11,
    Text(String) = 0x1e,
}

#[no_mangle]
pub fn worker(change: Change, previous: Vec<u64>) -> Response {
    let reply = match change {
        Change::Text(reason) => Response::Text(reason.to_string()),
        Change::Account(user) => Response::Account(user),
        Change::Success => Response::Bypass,
    };
    drop(previous);
    reply
}

// Keep a second element width using RawVec::reserve in the same unit.
#[no_mangle]
pub fn extend_words(dst: &mut Vec<u64>, words: &[u64]) {
    dst.extend_from_slice(words);
}

// Keep the Debug method even when ThinLTO eliminates the error path.
#[no_mangle]
pub fn describe(error: &std::fmt::Error) -> &dyn std::fmt::Debug {
    error
}
