//! Last step of the bootstrap from gossip. MIT.
use base::{Pair, Hash, Home, Message, State, Stored};
use std::{sync::Arc, thread::JoinHandle};

/// Reasons to give a peer up. Only the variants with a name are used here.
pub enum Failure {
    E0,
    E1,
    E2,
    E3,
    E4,
    E5,
    E6,
    E7,
    E8,
    E9,
    E10,
    E11,
    E12,
    E13,
    E14,
    E15,
    E16,
    E17,
    E18,
    E19,
    E20,
    E21,
    E22,
    E23,
    E24,
    E25,
    E26,
    E27,
    E28,
    E29,
    E30,
    E31,
    E32,
    E33,
    E34,
    E35,
    E36,
    E37,
    E38,
    E39,
    E40,
    E41,
    E42,
    E43,
    E44,
    E45,
    E46,
    E47,
    E48,
    E49,
    E50,
    E51,
    E52,
    E53,
    E54,
    E55,
    E56,
    E57,
    HeightMismatch { found: u64, expected: u64 },
    E59([u64; 8]),
    HashMismatch { found: Hash, expected: Hash },
    E61, E62, E63, E64, E65,
    Loader,
    HardforkMismatch,
}
const _: () = assert!(size_of::<Failure>() == 0x48);

/// What stays shared after the start.
pub struct Shared { pub bytes: Vec<u8>, pub message: Message, pub height: u64 }

pub type Loaded = (Result<Box<Stored>, Failure>, Vec<u8>);
pub type Started = (Box<State>, ((String, u64), Arc<Shared>));

#[inline(never)]
pub fn finish(loader: JoinHandle<Loaded>, height: u64, hardfork: u8, hash: &Hash, message: Message, home: Home) -> Result<Started, Failure> {
    let (state, bytes) = loader.join().map_err(|_| Failure::Loader)?;
    let state = state?;
    if state.height != height {
        return Err(Failure::HeightMismatch { found: state.height, expected: height });
    }
    let selected = home.select(height).unwrap();
    let state = base::upgrade(state, selected.clone(), home);
    if state.hardfork != hardfork {
        return Err(Failure::HardforkMismatch);
    }
    let found = base::root(&base::tree(&state, true));
    if found != *hash {
        return Err(Failure::HashMismatch { found, expected: *hash });
    }
    let shared = Arc::new(Shared { bytes, message, height });
    Ok((state, (selected, shared)))
}

/// Another user of the drop code of a state. Not compared.
#[inline(never)]
pub fn replace(state: &mut State, new: State) {
    *state = new;
}

/// Another user of thread handles in this unit. Not compared. The link then sees std's own
/// declaration of the handle's drop code, which cannot unwind.
#[inline(never)]
pub fn here() -> std::thread::Thread {
    std::thread::current()
}

/// Another user of the drop code of a pair of stores. Not compared.
#[inline(never)]
pub fn replace_pair(pair: &mut Pair, new: Pair) {
    *pair = new;
}
