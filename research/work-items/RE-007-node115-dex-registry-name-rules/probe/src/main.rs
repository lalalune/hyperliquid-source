//! Perp DEX short-name rule of node 115 (0x446ab10), rebuilt from the disassembly.
//! Called by the perp DEX registration handler 0x4469de0 and the action-dispatch venue name handlers.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameError {
    /// Not 2 to 4 bytes long.
    Length,
    /// Contains a reserved venue or asset name.
    Reserved,
    /// A character outside a..=z.
    NotLowercase,
}

/// Order as in the target's call sequence.
const RESERVED: [&str; 14] = ["nyse", "cme", "hl", "hyp", "hkex", "lse", "krx", "sgx", "cboe", "ice", "usd", "eth", "btc", "sol"];

// inline(never) is a build device: in the node the function lives in another crate and is called through the GOT.
#[inline(never)]
pub fn check_perp_dex_name(name: &str) -> Result<(), NameError> {
    if name.len() < 2 || name.len() > 4 {
        return Err(NameError::Length);
    }
    for w in RESERVED {
        if name.contains(w) {
            return Err(NameError::Reserved);
        }
    }
    #[cfg(not(for_loop))]
    if !name.chars().all(|c| c.is_ascii_lowercase()) {
        return Err(NameError::NotLowercase);
    }
    // Negative control (--cfg for_loop): the same rule as a for loop drops the end-of-string check after a
    // four-byte character and is 4 bytes shorter.
    #[cfg(for_loop)]
    for c in name.chars() {
        if !c.is_ascii_lowercase() {
            return Err(NameError::NotLowercase);
        }
    }
    Ok(())
}

/// Company caller: with a second user, str::contains stays out of line as in the node (0x43cd5b0, 2,437 bytes).
#[inline(never)]
pub fn company_contains(a: &str, b: &str) -> bool {
    a.contains(b)
}

fn main() {
    std::hint::black_box(company_contains as fn(&str, &str) -> bool);
    let f: fn(&str) -> Result<(), NameError> = std::hint::black_box(check_perp_dex_name);
    for s in ["ab", "abcde", "xhl", "aB", "zz"] {
        println!("{s}: {:?}", f(std::hint::black_box(s)));
    }
}
