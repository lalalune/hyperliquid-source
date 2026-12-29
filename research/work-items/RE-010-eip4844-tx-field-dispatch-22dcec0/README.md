# RE-010 — EIP-4844 transaction field dispatch at `0x22dcec0`

**0/1160 differing bytes** on Linux x86-64 node #115 after placing 1 text
`PC32` relocation (plus 19 `.rodata` jump-table `PC32` entries and 1
`.eh_frame` `PC32` entry in memory). The raw rustc function differs in 4 bytes.
The `.rodata` jump table at `0x5e97dc` matches with **0/76 differing bytes**
across all 19 length slots (`2..=20`). The [offline log](offline.log) records
8 passing Rust unit tests and two rejected one-byte corruptions.

Base commit `bdf0209e0c6575b86b7744231799e5ca62c6ec45`. The FDE covers
`[0x22dcec0, 0x22dd348)` (1,160 bytes) under the `zR` CIE with no LSDA. The
object has matching CIE and FDE instructions and no `.gcc_except_table` in the
target codegen unit.

Only [`target_fn`](src/main.rs) is claimed byte-exact. Enum and variant names
and the opaque return alternative remain inferred.

## Behavior and evidence

1. Checks unsigned `(len - 2) <= 18` (`len` in `2..=20`); lengths outside that
   range branch straight to `+0x47f` returning `Parsed(Field::Ignore)` (`(9, 11)`).
2. Indexes the 19-entry signed-32-bit PC-relative jump table at `0x5e97dc` to
   dispatch 12 accepted ASCII field/alias names across 11 enum variants
   (`chainId`, `nonce`, `gasLimit`/`gas`, `maxFeePerGas`, `maxPriorityFeePerGas`,
   `to`, `value`, `accessList`, `blobVersionedHashes`, `maxFeePerBlobGas`,
   `input`), including the 3-way length-5 `'i'`/`'v'`/`'n'` split.
3. Any byte mismatch jumps to `+0x47f` returning `(9, 11)`.

## Verification summary

| Artifact | SHA-256 |
|---|---|
| Node #115 (`hl-node`) | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Target window `[0x22dcec0, 0x22dd348)` | `8b7931aae10a01a96520d3c3acc31ae296c870df83d76c4e32275ab17275aa09` |
| Raw rustc `.text.target_fn` | `a55be3b09cc734b2f6ba8a7fe55a608b648920fc6f3b926f520453a5702ca2f1` |
| Placed `.text.target_fn` (0/1160 diff) | `8b7931aae10a01a96520d3c3acc31ae296c870df83d76c4e32275ab17275aa09` |
| Jump table `0x5e97dc` (0/76 diff) | `2b01f1e077fc7b26ac31b0ae0f15a8f66f3d8edb060c25a0236e83544e70a7cf` |

## Reproduction

Uses plain `rustc 1.95.0 (59807616e 2026-04-14)` (`--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16`, no `layout.py`, no inline asm, no custom LLVM flags):

```sh
python3 replay.py verify /tmp/neon_758_hl/hl-node
```
