//! Per-chain privileged address sets and `Chain` dispatch (`l1/src/chain_ext.rs:109:29`).
//!
//! Anchored to node #115:
//! - Dispatcher FDE `0x46f3fc0..0x46f40b0` (`240 B`, jump table `0x7d92d4`)
//! - Lazy initializers: Sandbox `0x46e7ff0`, Mainnet `0x46e83c0`, Testnet `0x46e87c0` (`3 x 968 B`)
//! - `.rodata` address tables: Mainnet `0x7db81e..0x7db85a`, Sandbox `0x7db85a..0x7db896`,
//!   Testnet `0x7db896..0x7db8d2`
//! - Tag-3 wrapper selector FDE `0x46f40b0..0x46f411d` (`109 B`, static `0x64fdb90`, initializer
//!   `0x46e7ec0`) and the separately gated static `0x64fdbb0` (initializer `0x46e8b90`)
//!
//! Evidence: `research/work-items/RE-015-node115-chain-set-selectors` (all five statics, their
//! exact keys and every direct reference; no instruction stores into any of the statics).

use crate::Address;

/// Panic message emitted by `0x46f401e` (`l1/src/chain_ext.rs:109:29`) for `ChainKind::Local`.
pub const INVALID_CHAIN_ERROR: &str = "invalid chain";

/// Node #115 `Chain` discriminant values dispatched through jump table `0x7d92d4`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ChainKind {
    Local = 0,
    Sandbox = 1,
    Testnet = 2,
    Mainnet = 3,
}

impl ChainKind {
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Local),
            1 => Some(Self::Sandbox),
            2 => Some(Self::Testnet),
            3 => Some(Self::Mainnet),
            _ => None,
        }
    }
}

/// Exact sorted 4-address set initialized by `0x46e7ff0` (`Sandbox`).
pub const SANDBOX_ADDRESSES: [Address; 4] = [
    // Inline 20-byte constant at 0x46e8018..0x46e804b
    [0x7d, 0xb9, 0x97, 0x2a, 0x23, 0x53, 0x70, 0xa3, 0x11, 0xd0, 0xae, 0x3d, 0xfc, 0x54, 0x5a, 0x95, 0x4c, 0x78, 0x65, 0x99],
    // .rodata 0x7db85a..0x7db896
    [0xa4, 0x0c, 0xf2, 0x73, 0xde, 0x4f, 0x77, 0x27, 0x8b, 0x91, 0x1d, 0xd4, 0xc6, 0xa0, 0x23, 0xd6, 0x06, 0x47, 0xd9, 0x79],
    [0xa8, 0x9a, 0x7f, 0x8a, 0xb7, 0xbc, 0xf9, 0xc5, 0x75, 0x42, 0xe2, 0x2d, 0xc0, 0xe4, 0xb7, 0x68, 0xb0, 0x10, 0x17, 0x62],
    [0xf0, 0x27, 0xb2, 0xab, 0xfa, 0x8d, 0xe8, 0x36, 0xd8, 0xcd, 0xcc, 0xe2, 0x2a, 0xf8, 0x8b, 0xb8, 0xaa, 0xce, 0xf8, 0x49],
];

/// Exact sorted 4-address set initialized by `0x46e83c0` (`Mainnet`).
pub const MAINNET_ADDRESSES: [Address; 4] = [
    // Inline 20-byte constant at 0x46e83e8..0x46e841b
    [0x5a, 0xc9, 0x9d, 0xf6, 0x45, 0xf3, 0x41, 0x48, 0x76, 0xc8, 0x16, 0xca, 0xa1, 0x8b, 0x2d, 0x23, 0x40, 0x24, 0xb4, 0x87],
    // .rodata 0x7db81e..0x7db85a
    [0x80, 0xf0, 0xcd, 0x23, 0xda, 0x5b, 0xf3, 0xa0, 0x10, 0x11, 0x10, 0xcf, 0xd0, 0xf8, 0x9c, 0x8a, 0x69, 0xa1, 0x38, 0x4d],
    [0xa8, 0x2f, 0xe7, 0x3b, 0xbd, 0x76, 0x8b, 0xc1, 0x5d, 0x1e, 0xf2, 0xf6, 0x14, 0x2a, 0x21, 0xff, 0x8b, 0xd7, 0x62, 0xad],
    [0xdf, 0x35, 0xae, 0xe8, 0xef, 0x56, 0x58, 0x68, 0x61, 0x42, 0xac, 0xd1, 0xe5, 0xab, 0x5d, 0xbc, 0xdf, 0x8c, 0x51, 0xe8],
];

/// Exact sorted 4-address set initialized by `0x46e87c0` (`Testnet`).
pub const TESTNET_ADDRESSES: [Address; 4] = [
    // Inline 20-byte constant at 0x46e87e8..0x46e881b
    [0x17, 0x20, 0x54, 0xcf, 0xc0, 0x1b, 0x32, 0xef, 0xfe, 0x0b, 0xf6, 0xaf, 0x7a, 0x15, 0xb3, 0x6e, 0x1a, 0xd7, 0x30, 0xb3],
    // .rodata 0x7db896..0x7db8d2
    [0x3c, 0x83, 0xa5, 0xca, 0xe3, 0x2a, 0x05, 0xe8, 0x8c, 0xa6, 0xa0, 0x35, 0x0e, 0xdb, 0x54, 0x01, 0x94, 0x85, 0x1a, 0x76],
    [0x4d, 0xbf, 0x39, 0x4d, 0xa4, 0xb3, 0x48, 0xb8, 0x8e, 0x80, 0x90, 0xd2, 0x20, 0x51, 0xaf, 0x83, 0xe4, 0xcb, 0xae, 0xf4],
    [0x94, 0x6b, 0xf3, 0x13, 0x5c, 0x7d, 0x15, 0xe4, 0x46, 0x2b, 0x51, 0x0f, 0x74, 0xb6, 0xe3, 0x04, 0xaa, 0xbb, 0x5b, 0x21],
];

/// Resolves the per-chain address set matching `0x46f3fc0` (`l1/src/chain_ext.rs:109:29`).
///
/// `ChainKind::Local` returns `Err(INVALID_CHAIN_ERROR)` where the native binary panics.
pub const fn chain_addresses(chain: ChainKind) -> Result<&'static [Address; 4], &'static str> {
    match chain {
        ChainKind::Local => Err(INVALID_CHAIN_ERROR),
        ChainKind::Sandbox => Ok(&SANDBOX_ADDRESSES),
        ChainKind::Testnet => Ok(&TESTNET_ADDRESSES),
        ChainKind::Mainnet => Ok(&MAINNET_ADDRESSES),
    }
}

/// Returns `true` iff `addr` is present in the chain's privileged address set.
pub fn is_chain_privileged_address(chain: ChainKind, addr: &Address) -> Result<bool, &'static str> {
    let set = chain_addresses(chain)?;
    Ok(set.binary_search(addr).is_ok())
}

/// Key that `0x46e7ec0` adds to a clone of the Mainnet set: 16 bytes loaded from `.rodata`
/// `0x7db8d2` followed by the immediate dword `0xfd982749`.
pub const MAINNET_WRAPPER_EXTRA: Address = [
    0x66, 0xbe, 0x52, 0xec, 0x79, 0xf8, 0x29, 0xcc, 0x88, 0xe5, 0x77, 0x8a, 0x25, 0x5e, 0x2c, 0xb9, 0x49, 0x27, 0x98, 0xfd,
];

/// Exact sorted set that `0x46e7ec0` publishes in static `0x64fdb90`: the Mainnet set plus
/// [`MAINNET_WRAPPER_EXTRA`]. Selector `0x46f40b0` and its five inlined copies return it for Mainnet.
pub const MAINNET_WRAPPER_ADDRESSES: [Address; 5] = [
    MAINNET_ADDRESSES[0],
    MAINNET_WRAPPER_EXTRA,
    MAINNET_ADDRESSES[1],
    MAINNET_ADDRESSES[2],
    MAINNET_ADDRESSES[3],
];

/// First key that `0x46e8b90` inserts before the four Mainnet keys (static `0x64fdbb0`).
pub const GATED_TAG3_EXTRA: Address = [
    0x57, 0x95, 0xab, 0x6e, 0x71, 0xec, 0xbe, 0xfa, 0x25, 0x5f, 0xc4, 0x72, 0x8c, 0xc3, 0x48, 0x93, 0xba, 0x99, 0x2d, 0x44,
];

/// Exact sorted set in static `0x64fdbb0` ([`GATED_TAG3_EXTRA`] plus the Mainnet set). All twelve
/// RIP-relative references to it (and its `Once` state `0x64fdbc8`) sit in the fall-through block of
/// `cmp byte ptr [rbx + 0x72], 3; jne` in `0x2aeaef0` / `0x2cb6500`, or in the cold `Once` block
/// entered only from there.
///
/// The `+0x72` gate byte is a `Chain` discriminant: in both node-run poll futures
/// (`0x2aeaef0`, `0x2cb6500`) state 0 copies the future's byte `+0x70 -> +0x72`
/// (`movzx eax, byte [rbx+0x70]; mov byte [rbx+0x72], al`) and the gated set is read only when that
/// byte equals `3` (`ChainKind::Mainnet`). Evidence and binary-derived gate records:
/// `research/work-items/RE-015-node115-locus-chain-field-and-gate`.
pub const GATED_TAG3_ADDRESSES: [Address; 5] = [
    GATED_TAG3_EXTRA,
    MAINNET_ADDRESSES[0],
    MAINNET_ADDRESSES[1],
    MAINNET_ADDRESSES[2],
    MAINNET_ADDRESSES[3],
];

/// Models the `+0x72`-gated read of static `0x64fdbb0`: the gated set is used iff the `Chain`
/// discriminant is `Mainnet` (gate `== 3`); every other chain takes the ungated path and never
/// reaches this set. Returns `None` where the native gate is not taken.
pub const fn gated_tag3_addresses(chain: ChainKind) -> Option<&'static [Address; 5]> {
    match chain {
        ChainKind::Mainnet => Some(&GATED_TAG3_ADDRESSES),
        _ => None,
    }
}

/// Returns `Some(true/false)` for membership in the `+0x72`-gated set when the gate fires
/// (`Mainnet`), and `None` for every chain that does not reach static `0x64fdbb0`.
pub fn is_gated_tag3_address(chain: ChainKind, addr: &Address) -> Option<bool> {
    let set = gated_tag3_addresses(chain)?;
    Some(set.binary_search(addr).is_ok())
}

/// Resolves selector `0x46f40b0`: Mainnet selects static `0x64fdb90`; every other tag tail-calls
/// `0x46f3fc0` (see [`chain_addresses`]), so `Local` keeps the `invalid chain` error.
pub const fn chain_wrapper_addresses(chain: ChainKind) -> Result<&'static [Address], &'static str> {
    match chain {
        ChainKind::Mainnet => Ok(&MAINNET_WRAPPER_ADDRESSES),
        ChainKind::Local => Err(INVALID_CHAIN_ERROR),
        ChainKind::Sandbox => Ok(&SANDBOX_ADDRESSES),
        ChainKind::Testnet => Ok(&TESTNET_ADDRESSES),
    }
}

/// Returns `true` iff `addr` is present in the set chosen by selector `0x46f40b0`.
pub fn is_chain_wrapper_address(chain: ChainKind, addr: &Address) -> Result<bool, &'static str> {
    let set = chain_wrapper_addresses(chain)?;
    Ok(set.binary_search(addr).is_ok())
}
