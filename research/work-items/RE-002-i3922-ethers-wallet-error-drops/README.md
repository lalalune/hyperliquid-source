# RE-002 · Drop glue of the ethers-signers wallet error (two windows)

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis and an offline Rust
rebuild. No captured binary is executed. Issue #3922 (evm-rpc part p01 list).

## Observation

0x158a690 (269 B) switches on a byte tag through a 14-entry jump table: tag 0 drops an
`Option<Box<dyn Error>>` (the `signature::Error` source), tag 2 calls the registered
`drop_in_place<std::io::Error>` at 0x158a3f0, tag 3 drops a nested niche-tagged enum (index 1 an
io::Error, dataful index 4 a String) and tag 13 a String; every other tag drops nothing. That is the layout of
`coins_bip32::Bip32Error` (BackendError(ecdsa::Error), EllipticCurveError, IoError, SerError(coins_core SerError),
..., MalformattedDerivation(String) at index 13). Its only caller, 0x158bca0 (302 B), is the first slot of a
vtable (drop of a 40-byte value) and sends tag 0 to 0x158a690 with the payload at +8: the drop of
`ethers_signers::WalletError`, whose first variant is Bip32Error. The vtable belongs to the
`base/src/wallet.rs` unwrap described in [RE-001-node115-foundation-wallet-result](../RE-001-node115-foundation-wallet-result).
The variant names of both types are confirmed independently by the Debug formatters in
[RE-002-node115-ethers-signers-error-debug](../RE-002-node115-ethers-signers-error-debug).

## Build

[harness/](harness/) is the ethers-signers 2.0.14 probe of that packet (same lockfile: coins-bip32 0.8.7,
k256 0.13.4, jemalloc, opt-level 3, ThinLTO, overflow checks, 16 codegen units) plus a small library crate
[harness/w](harness/w/src/lib.rs) whose one function calls `unwrap()` on `Result<u8, WalletError>`.
[build.sh](build.sh) copies the post-ThinLTO objects of that library crate.

The crate matters. Built in the library crate, both drops are 269 and 302 bytes and the cleanup pad of the
`Box<dyn Error>` drop inlines the deallocation, as in #115. Built in the binary crate of the same build, they are
238 and 271 bytes: the cleanup pad calls an out-of-line `<Box<T> as Drop>::drop` (negative control in
[offline.log](offline.log), 0 windows).

## Result

[match.py](match.py) (the matcher of that packet, restricted to `drop_in_place` bodies) compares each
compiled body with every uncompared .text FDE of equal length. Relocation fields are resolved against #115 and
checked, never copied into the body. All direct callees (`drop_in_place<std::io::Error>` at 0x158a3f0, and
0x158a690 for 0x158bca0) equal their compiled bodies, allocator calls resolve to `_rjem_sdallocx` and the
unwind call to `_Unwind_Resume`. The two jump tables (in .rodata) are recorded as "relative table" and are not
checked.

| start | bytes | raw-equal | function |
|---|---:|---:|---|
| 0x158a690 | 269 | 241 | `core::ptr::drop_in_place<coins_bip32::Bip32Error>` |
| 0x158bca0 | 302 | 270 | `core::ptr::drop_in_place<ethers_signers::wallet::private_key::WalletError>` |

Two windows, 571 bytes, every byte outside relocation fields equal, no callee differs
([windows.json](windows.json), [bodies.bin](bodies.bin)). Published-crate drop glue: component foundation
(the caller is the base wallet), dependency vendored-crates. No other free FDE of these lengths matches.

## Unknowns

In #115 the drop glue is instantiated in a first-party library crate (base); the wl crate here is a
stand-in with the same role. The jump-table contents are not compared.

## Reproduce

    sh build.sh TMP && python3 match.py TMP/objects
    python3 tools/run_tests.py --only tests/test_i3922_ethers_wallet_error_drops_115.py
