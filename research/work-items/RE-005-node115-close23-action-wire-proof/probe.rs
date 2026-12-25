// SPDX-License-Identifier: MIT
// Only the observed prefix is represented. The payload is borrowed, never read.
#[repr(C)]
pub struct ActionPrefix {
    word: u64,
    payload: u64,
}

mod child {
    #[cold]
    #[inline(never)]
    pub fn tagged(_: &u64, _: &[&str; 4]) -> bool {
        true
    }
}

// A set low bit rejects byte mode. Preserve both comparison widths.
#[unsafe(no_mangle)]
pub fn probe(action: &ActionPrefix) -> bool {
    let index = action.word.checked_sub(134).unwrap_or(20);
    if (28..92).contains(&(index as u32)) {
        return true;
    }
    std::hint::cold_path();
    if index < 27 {
        return true;
    }
    let payload = &action.payload;
    let names = ["Action", "SpotDeploy", "type", "spotDeploy"];
    child::tagged(payload, &names)
}
