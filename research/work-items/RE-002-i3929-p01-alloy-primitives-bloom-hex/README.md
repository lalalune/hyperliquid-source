# RE-002 #3929 p01 · alloy-primitives Bloom::accrue_raw_log, Address/B256/Bytes Debug, sol-types Panic Display, alloy-eips BlockId Debug (library code)

Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. MIT. No gate change. Published-crate
functions (`dependency: vendored-crates, vendored-crates:alloy-primitives`), not first-party credit.

## Result

Seven functions (six on the vendored-crates-p01 list, one on the rust-core-p01 list) equal one compiled alloy-primitives 1.6.1 / alloy-sol-types 1.6.1 / alloy-eips 2.1.1 body each outside
relocation fields (`verify.py`, [records.json](records.json)):

| Address | Bytes | Function |
| --- | ---: | --- |
| 0x144f630..0x144f95c | 812 | `Bloom::accrue_raw_log(&mut self, Address, &[B256])` (asm-keccak) |
| 0x144fb50..0x144fe2a | 730 | `FixedBytes<20>::fmt_hex::<false>` (const-hex encode inlined, SSSE3 dispatch) |
| 0x1450870..0x145087a | 10 | `<Address as Debug>::fmt` (`mov edx,1; jmp fmt_hex`) |
| 0x1450260..0x14502cf | 111 | `Bytes as Debug::fmt` = `Bytes as LowerHex::fmt` (two identical compiled instances; `f.pad(&hex::encode_prefixed(..))`) |
| 0x143e330..0x143e405 | 213 | `FixedBytes<32> as Debug::fmt` (generic, instantiated in the user crate; calls its own `encode_ssse3` copy) |
| 0x1453330..0x14534e6 | 438 | alloy-sol-types 1.6.1 `Panic as Display::fmt` (`panic` prefix, `PanicKind` strings, U256 LowerHex callee 0x1453140) |
| 0x143de20..0x143e007 | 487 | alloy-eips 2.1.1 `BlockId as Debug::fmt` (eip1898.rs: `Number` tail-calls `BlockNumberOrTag` Display 0x143e010 through the GOT; `Hash` inlines `RpcBlockHash` Debug: `require_canonical` None -> inlined `B256` Debug with const-hex SSSE3 dispatch, else `debug_struct("RpcBlockHash")` with two `DebugStruct::field` calls and an inlined `finish`) |

Registered as six windows, 2,314 bytes (first commit), plus 0x143de20, 487 bytes (added 2026-12-23; 12 of its 13 relocation fields resolve equal, the open one is the `std_detect` CACHE GOT load), in
[vendored-crates-p01-alloy-primitives-bloom-hex.json](../../byte-windows/vendored-crates-p01-alloy-primitives-bloom-hex.json).
No extent was registered before (`overlaps.py` prints nothing, see [offline.log](offline.log)).

Of the 52 relocation fields, 42 resolve equal in the target and 10 stay open (imports: the
`KECCAK_ASM_SHA3_absorb/squeeze` GOT calls, `std_detect` cache GOT loads, `_rjem_sdallocx`, `_Unwind_Resume`);
see the verify.py output in offline.log. Two functions have every reference equal: the Address Debug stub and Panic Display (all its PanicKind strings and callees). The equal callees include
`const_hex::encode_ssse3` copies and, for the Bytes formatter, `const_hex::encode_inner` 0x14500d0 and `Formatter::pad`.

## Observations in #115

- 0x144f630 is reached only through GOT slot 0x64dfb88 (one call site, in the unregistered function at 0x43144e0),
  next to slot 0x64dfb90 of `Bloom::accrue` 0x144f960 (registered by
  [RE-011-i3922-evm-rpc-log-bloom-filters](../RE-011-i3922-evm-rpc-log-bloom-filters/README.md)). The body hashes the
  20-byte address and then each 32-byte topic with keccak (rate 0x88) and sets three bloom bits per hash.
- 0x1450870 is in GOT slot 0x64dfba8 (4 call sites: 0x2a02855, 0x2a0291c, 0x43c6475, 0x43c653c, inside two
  `OnceCell Debug` bodies) and in two vtables (0x644b208, 0x64740b0). It jumps to 0x144fb50.
- 0x1450260 sits in 7 data slots (0x64442a0, 0x644a868, 0x644b268, 0x6474110, 0x6487bf0, 0x648f478, 0x64ab680).
- 0x143e330 sits in one data slot (0x63f53b0) and calls its own `encode_ssse3` copy 0x143e560.
- 0x144fb50 writes the `0x` prefix (`movw 0x7830`) and 40 hex digits.

## Harness

The harness is the RE-011 log-bloom harness (alloy-primitives 1.6.1 with `asm-keccak`, keccak-asm 0.1.6, the
same profile), with seven exported callers appended (and a direct `alloy-sol-types = "=1.6.1"` dependency; the lock already held 1.6.1 and gains only the root dependency line) to `src/lib.rs` and called from
`src/main.rs`: `raw_log_bloom` (accrue_raw_log), `addr_debug`, `addr_dyn_debug`, `bytes_dyn_debug`, `b256_dyn_debug`, `panic_display` and `blockid_dyn_debug` (added with 0x143de20)
(`&dyn Debug` uses, which keep the Debug and Display impls out of line). Without them ThinLTO drops all
these functions (negative control in offline.log, recorded with the first six: the unmodified RE-011 harness has none of their symbols). The 0x144f630 window has since been replaced on main by a linked match from RE-002-node115-tokio-alloy-trie-roots; this packet is kept there as its `prior_candidate`.
`extract.py`, `link.py`, `target.py` are copied unchanged from RE-011. `verify.py` is RE-011's, with
the panic-location controls skipped when no 24-byte location record is reachable (none is, here) and one
code-byte control per function that flips every identical compiled instance.

## Reproduce

From the repository root, on Linux x86-64 with rustc 1.95.0 and the crates in the lock:

```
d=research/work-items/RE-002-i3929-p01-alloy-primitives-bloom-hex
(cd $d && sha256sum -c MANIFEST.sha256)
sh $d/build.sh NEW_DIRECTORY
mkdir OUT
PYTHONPATH=$d python3 -B $d/extract.py "NEW_DIRECTORY/target/release/deps/evm_rpc_api-*.rcgu.o" OUT $(cat $d/addresses.txt)
cmp OUT/objects.bin $d/objects.bin
python3 -B $d/verify.py
```

Two builds in different directories gave identical objects.bin and objects.json (offline.log is the second).

## Unknowns

- Which first-party function 0x43144e0 (3,482 B, calls accrue_raw_log) is; not attributed here.
- The window component is `foundation` (the caller area 0x430d1b0..0x43158c0 is foundation-attributed alloy-trie
  and revm code); the code itself is alloy-primitives.
