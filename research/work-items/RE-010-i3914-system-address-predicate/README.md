# RE-010 #3914: system-address predicate `0x421a680` (semantics, target vectors, partial rebuild)

- Component ID: `l1-shared` (issue #3914). The ownership verdict is
  [RE-001-i3914-l1-shared-residual-ownership](../RE-001-i3914-l1-shared-residual-ownership/README.md)
  (grade `value-constants`); this packet does not change it.
- Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The node is never executed.
- Claim status: observations from bytes, executed semantics through the offline interpreter, and a
  rebuild that is **not** byte-identical. No window is registered and no gate changes.
- Scope: the FDE `0x421a680..0x421a732` (178 B). Excluded: what its three callers do with the
  result, and why the constants have these values.
- Crate: [`src/l1-shared/src/system_address.rs`](../../../src/l1-shared/src/system_address.rs), test
  `src/l1-shared/tests/system_address_115.rs`.

## Reproduce

From the repository root (Python 3.12 with capstone and pyelftools, `cargo +1.95.0`, offline):

```sh
python3 -B research/work-items/RE-010-i3914-system-address-predicate/verify.py
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --manifest-path src/l1-shared/Cargo.toml
bash research/work-items/RE-010-i3914-system-address-predicate/rust_mutants.sh
objdump -d -Mintel --start-address=0x421a680 --stop-address=0x421a732 artifacts/node/115/hl-node
```

`verify.py` pins `records.json`, `probe-body.bin` and `src/l1-shared/tests/system_address_vectors.tsv`;
`--write` regenerates them. It builds the probe twice in a temporary directory under `work/` and runs
only the probe's own assertions. `offline.log` holds one run of the three commands.

## Observations (bytes)

- One `.text` FDE `0x421a680..0x421a732`, no LSDA, 40 instructions, body SHA-256
  `86d163051d70f09c2eafd1561f64e8e3360f76f8fc4e3f91f117471b1d695578`.
- `rdi` points at a 20-byte value. It is compared with two `.rodata` constants by `pcmpeqb`:
  16 bytes at `0x450f20` (all `0x22`) and 4 bytes at `0x451390` (`22222222` followed by 12 zero
  bytes). Equal: return 1 (`0x421a727`).
- Otherwise two 20-byte values are written at `rsp+0x8` and `rsp+0x1c`, contiguous (40 bytes): each
  is `0x20` (`c6 44 24 08 20`, `c6 44 24 1c 20`), eleven zero bytes, and an 8-byte tail; the second
  tail is `movabs 0x9f86010000000000`, i.e. big-endian `0x000000000001869f` = 99,999, the first is 0.
- `memcmp(rsp+0x8, rdi, 20)` through GOT `0x64dfb50` (`R_X86_64_GLOB_DAT memcmp@GLIBC_2.2.5`):
  greater than 0 returns 0. Then `memcmp(rdi, rsp+0x1c, 20)` and `shr eax, 31` returns its sign bit.
- The only RELATIVE pointing at the start is slot `0x64e7b70`. `call [rip+disp]` through it occurs
  at `0x2c352f4`, `0x557975b`, `0x557babb`, in FDEs `0x2c343b0`, `0x55788e0`, `0x557ac40` (none of
  the three is in the byte-window registry today).

## Executed semantics

The body was interpreted by `tools/x86_115.py` with `memcmp` served by a hook (byte difference, and
again with only its sign: identical results). 570 addresses: twenty 0x22 bytes and its 40 one-byte
neighbours; the `0x20` addresses with index 0, 1, 2, 255, 256, 65,535, 65,536, 99,997, 99,998,
99,999, 100,000, 2^32 and 2^64-1; a nonzero byte at each of positions 1..11; edge patterns; and 500
seeded random cases. 107 are accepted. All 40 instructions execute. The result equals the reading

`a == [0x22; 20] || [0x20, 0 x 19] <= a < [0x20, 0 x 11, be64(99_999)]` (byte order),

and the Rust function returns the same for every vector. Seven one-byte target mutations (both
bound prefixes, the `0x01` of the upper tail, `jg`->`jge`, `shr 31`->`30`, the equality arm, a
`.rodata` byte) each change at least one vector (`records.json`, `mutation_controls`), and seven
mutants of the Rust function are rejected by the vector test (`rust_mutants.sh`, `offline.log`).

## Inferences

- The comparison is a derived lexicographic `Ord` on a 20-byte address (two `memcmp`, sign only),
  and the 40-byte stack object is a `Range` of two such addresses with `contains`.
- Reading the constants as Hyperliquid system addresses (`0x2222...` and `0x20` followed by a token
  index) is an interpretation; the names in the crate (`HYPE_SYSTEM_ADDRESS`,
  `token_system_address`, `SYSTEM_INDEX_END`) are ours.

## Rebuild (partial, not registered)

`probe/` (MIT, Rust 1.95.0, release, opt-level 3, ThinLTO, overflow checks, `--emit-relocs`) builds
the reading above. Two builds agree. The body is 178 bytes like the target; 135 positions are raw
equal; the 4 relocation fields (two `R_X86_64_PC32` constant loads, two `R_X86_64_GOTPCRELX`
`memcmp` calls) are masked; 27 of the 162 other positions differ, all inside `0x55..0x74`. Those
are the same five instructions in a different order (`0x20` byte and tail of each bound, plus the
`movabs`): the target writes the upper bound's before the lower bound's, the probe the lower
bound's first. Everything else, including the four zeroing stores, the frame and all branches, is
byte-equal.

Shapes tried without moving that order (development runs, not replayed here): a `let` or early
`return` for the equality test, `start <= a && a < end`, `Range { end, start }`, bounds bound by
`let` in either order, `[0, 99_999].map(..)`, a `Range`-returning helper, the helper writing the
tail first or through `from_low_u64_be`/`from_slice`/`From<[u8; 20]>`/a `const fn`, the helper and
`Address` in an upstream crate with and without `#[inline]`, and codegen units 1/4/256, fat LTO and
no LTO. The probe IR shows that the final store order follows the IR order after inlining
(`-print-after=codegenprepare`); which source gives the target's order is unknown.

## Limits and next question

No window, no identity credit and no gate claim. The callers, the meaning of the result and the
origin of the constants are not analysed. Next: find the source form that puts the upper bound's
stores first (or show it comes from an upstream inlining order), then register the window with
the four relocation fields checked.
