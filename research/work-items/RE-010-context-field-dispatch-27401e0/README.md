# RE-010 — Consensus context field dispatch at `0x27401e0`

**0/1424 differing bytes** on Linux x86-64 node #115 after placing 1 text
`PC32` relocation (plus 14 `.rodata` jump-table `PC32` entries and 1
`.eh_frame` `PC32` entry in memory). The raw rustc function differs in 4 bytes.
The `.rodata` jump table at `0x5f4788` matches with **0/56 differing bytes**
across all 14 length slots (`3..=16`). The [offline log](offline.log) records
9 passing Rust unit tests and two rejected one-byte corruptions.

Base commit `bdf0209e0c6575b86b7744231799e5ca62c6ec45`. The FDE covers
`[0x27401e0, 0x2740770)` (1,424 bytes) under the `zR` CIE with no LSDA. The
object has matching CIE and FDE instructions and no `.gcc_except_table` in the
target codegen unit.

Only [`target_fn`](src/main.rs) is claimed byte-exact. Enum and variant names
and the opaque return alternative remain inferred.

## Behavior and evidence

1. Checks unsigned `(len - 3) <= 13` (`len` in `3..=16`); lengths outside that
   range branch straight to `+0x587` returning `Parsed(Field::Ignore)` (`(9, 13)`).
2. Indexes the 14-entry signed-32-bit PC-relative jump table at `0x5f4788` to
   dispatch 15 accepted ASCII field/alias names across 13 enum variants
   (`hardfork_height`/`initial_height`, `hardfork`, `height`, `tx_index`,
   `round`/`consensus_round`, `time`, `prev_time`, `next_oid`, `next_lid`,
   `next_twap_id`, `system_nonce`, `use_system_nonce`, `mac`), including
   first-byte splits for lengths 8, 12, and 15 and the `next_oid`/`next_lid`
   byte-5 split.
3. Any byte mismatch jumps to `+0x587` returning `(9, 13)`.

## Verification summary

| Artifact | SHA-256 |
|---|---|
| Node #115 (`hl-node`) | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Target window `[0x27401e0, 0x2740770)` | `9537c1144d32f46511a8cd05bf198c9a27e978d62418ed71277c90b579629be9` |
| Raw rustc `.text.target_fn` | `8a04838f18590997992c7c54ddcfd5d387dd946a157ad26c121a5dce482ecb14` |
| Placed `.text.target_fn` (0/1424 diff) | `9537c1144d32f46511a8cd05bf198c9a27e978d62418ed71277c90b579629be9` |
| Jump table `0x5f4788` (0/56 diff) | `931d181ce35c2c53ef6972c30b2be6175b70959281ed31f4857ec7a007004238` |

## Reproduction

Uses plain `rustc 1.95.0 (59807616e 2026-04-14)` (`--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16`, no `layout.py`, no inline asm, no custom LLVM flags):

```sh
python3 replay.py verify /tmp/neon_758_hl/hl-node
```
