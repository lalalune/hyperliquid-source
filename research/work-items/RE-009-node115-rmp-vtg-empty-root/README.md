# RE-009 #115 named vtg empty tracker root comparison

Compare the complete raw slot 32 subtree for a named RMP `exchange.vtg` with no tracked records at an exact checkpoint height. The named checkpoint and independent raw export use separate SHA-256 pins. The reference tree must reproduce its declared raw digest before the scoped comparison runs.

The named Exchange writer at `0x54812a0` passes `+0x3d40` through `0x56784c0` to `0x5372500`. Its three named fields are `name`, `hsc` and `i`. The slot 32 visitor `0x57c0c70` preserves this order, passing source base, a zero-width source address at `+0x38`, and tracked records at `+0x18` respectively.

| Raw path | Empty tracking-state projection |
|---|---|
| `[32,0]` | BLAKE3 of the tracker name's UTF-8 byte length as a little-endian u64, followed by the exact UTF-8 bytes. `0x141b610` passes the pointer and length to `0x141a8c0`, which stores the length word before the bytes (corrected; see below). |
| `[32,1]` | An initialized empty branch. Constructor `0x14ceaa0` sets its child count to zero; visitor `0x14ceac0` appends no bytes. |
| `[32,2]` | A branch with count leaf at child 2. Empty record count takes no rows through child 0 or 1 in `0x4da1ba0`; both retain their initial absent state. The count's primitive writer receives an eight-byte zero. |

Files and exact helper source pins from [#7445](https://github.com/lalalune/hyperliquid-source/pull/7445) and [#7404](https://github.com/lalalune/hyperliquid-source/pull/7404) are encoded in `compare_empty_tracker.py`. Use `python -B research/work-items/RE-009-node115-rmp-vtg-empty-root/verify.py --helpers PATH --rustc PATH` from the checkout root. The verifier authenticates the #115 ELF and uses synthetic controls for empty, ASCII and multibyte names as well as incorrect raw structure and stale digest. The ELF is never executed. This covers the complete branch for the specified empty-record input. Populated tracker state and real network checkpoint parity remain unverified.

## Correction (2026-12-17): `[32,0]` carries a length prefix

The packet as landed in `82b1ff86361fa4f5a1c02b7444bffd5fff0636f9` stated:

> `[32,0]` | BLAKE3 of the exact UTF-8 tracker name bytes. `0x141b610` passes the pointer and length to the raw update helper.

That leaf rule is wrong for #115. Its first offline run (the first five lines of `offline-log.txt`, kept unchanged) passed only because the controls built the reference export with the same unprefixed rule; no target bytes were compared for this leaf. `RE-009-node115-hash-signature-tracker-root` found the conflict: its slot 56/57 inner tracker visitors use the same name descriptor `0x64a61d8`.

Binary evidence, re-checked by `verify.py` against the ELF:

- `0x141b610` (FDE `0x141b610..0x141b633`) writes only when the node word is `0x8000000000000000` (`xor eax, eax; cmp rax, [rsi]; jno`). It loads the leaf writer from `[node + 8]`, `rsi = [name + 8]` (pointer) and `rdx = [name + 0x10]` (byte length), then calls `0x141a8c0`.
- `0x141a8c0` (FDE `0x141a8c0..0x141a9f7`) keeps the length in `rbx` (`0x141a8c9`). With more than eight free bytes it stores it as a qword and advances by eight (`0x141a8e8 mov [rcx + rax], rbx; add rax, 8`). Otherwise it passes `&length, 8` (`0x141a924`..`0x141a937`) to the slow writer `0x141adb0` (relocated slot `0x64df4a8`). Only then does it copy the bytes: `memcpy` (GLOB_DAT `0x64df508`) at `0x141a90d`, or `0x141adb0` at `0x141a986`.
- `0x141adb0` flushes the buffer into the hasher at writer `+0x20` through slot `0x64df510` (`0x160b3a0`) before appending. Both paths therefore feed the same byte stream, LE64(length) followed by the bytes, into the leaf's BLAKE3.

This agrees with `RE-009-node115-rmp-display-name-root`, `RE-009-node115-clearinghouse-universe-root` and `RE-009-node115-clearinghouse-perpmeta-root`, which reach the same writer. `compare_empty_tracker.py` now expects `BLAKE3(LE64(len) || name)`. `verify.py` keeps the original rule as a negative control: for the empty, ASCII and multibyte names, a reference export whose `[32,0]` is the unprefixed hash is rejected with only `name` differing. A character-count prefix is also rejected for the multibyte name (2 characters, 6 bytes). The corrected run is appended to `offline-log.txt`; it used msgpack 1.0.5 (the copy vendored with pip 24.0) through a path shim instead of the original msgpack 1.1.2.
