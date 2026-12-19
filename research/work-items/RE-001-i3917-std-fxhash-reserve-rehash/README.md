# RE-001 #3917: six std HashMap reserve_rehash bodies with an inlined rustc-hash FxHasher

Worker packet from the bridge lane (bridge-p01), issue #3917. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

Six compiled bodies equal six complete #115 FDEs outside their relocation operands: 0x1558050, 0x15585c0,
0x1559270, 0x1559e80, 0x155abb0 and 0x155b160, 8,503 bytes in all (`offline.log`). Each is
`hashbrown::raw::RawTable<T>::reserve_rehash` from the Rust 1.95.0 sysroot (std's hashbrown 0.16.1; every body
references the Location `/rust/deps/hashbrown-0.16.1/src/raw/mod.rs:37:40`) with the rustc-hash 2.x
`FxBuildHasher` hasher inlined. All 58 operands are bound in `records.json`: the shared `rehash_in_place` at
0x1542df0, the per-table hasher closure and drop function, jemalloc, memset/memcpy and panic slots.

The windows are upstream code: component `foundation` (the callers are the node's lock and critical-message
diagnostics, which call these bodies through GOT slots) with dependency `rust-std`. They are not first-party
credit. The owners table lists all six as `sysroot:hashbrown` (lead).

| #115 | bytes | element layout read from #115 |
| --- | ---: | --- |
| 0x1558050 | 1,383 | (&str, u32) key, 24-byte value without drop, 48-byte buckets |
| 0x15585c0 | 1,431 | ((&str, u32), u8) key, 16-byte value without drop, 48-byte buckets |
| 0x1559270 | 1,359 | String key, 608-byte value with drop (#115 calls drop_in_place of timing::Timing), 632-byte buckets |
| 0x1559e80 | 1,446 | {u64, (&str, u32)} key hashed id first, String value, 56-byte buckets |
| 0x155abb0 | 1,454 | (&str, u32) key, 64-byte value holding a String, 88-byte buckets |
| 0x155b160 | 1,430 | ((&str, u32), u8) key, 56-byte value without drop, 88-byte buckets |

## How the layouts were read

* Hasher: the multiplier 0xf1357aea2e62a9c5, the pi-digit `hash_bytes` constants and `rol 20` are rustc-hash
  2.0.0/2.1.0 (2.1.1 rotates by 26). The two releases have the same code; `probe/vendor/rustc-hash-2.1.0` is the
  crates.io 2.1.0 source with the optional `rand` dependency removed from its manifest.
* Key fields and hash order: folded constants divide out as K, K^2 and 0xff*K (the `write_str` terminator), which
  gives the order str, u32, u8 and, for 0x1559e80, a u64 hashed before the string but stored at +0x18.
* Values: element size from the `rehash_in_place` argument, drop behaviour from the drop pointer (null, or the
  drop function's field offsets). Value types in the probe are stand-ins of the same size and drop behaviour.

## What decided the bytes

* Allocator: prefixed jemalloc (`probe/support`, the stub used by earlier packets). With the default allocator the
  sized free and the stack frame differ.
* `share-generics.sh` builds the `lk` crate with `-Zshare-generics=yes` (the instances are exported, so the
  `fallibility` argument is not constant-folded, as in #115) and one codegen unit. With 2 or 4 units every body has
  a different size (`offline.log`, `controls.py`).
* Symbol names in `records.json` are stored without crate hashes and LLVM suffixes, which depend on the checkout.

## Limits

* The names of the key and value types are not recovered; the labels state layouts only.
* Operand destinations are taken from #115 and checked for consistency (one destination per symbol across the six
  bodies; location file, line and column; constant bytes), not predicted by a link.
* Two neighbouring reserve_rehash bodies, 0x1558b60 and 0x155a430, hash SipHash keys through an out-of-line
  `hash_one` and are not covered here.

## Check

`python3 verify.py` compares the committed compiler output with #115, flips every target byte and drops every
operand. `--build` compiles the probe twice first with rustc 1.95.0, offline and locked.
