# RE-010 — Epoch field dispatch at `0x2740bd0`

**0/871 differing bytes** on Linux x86-64 node #115 after placing 1 text `PC32` relocation (plus 14 `.rodata` jump-table `PC32` entries and 1 `.eh_frame` `PC32` entry in memory).
The raw rustc function differs in 4 bytes. The `.rodata` jump table at `0x5f4830` matches with **0/56 differing bytes** across all 14 length slots (`9..=22`).
The [offline log](offline.log) records 8 passing Rust unit tests and two
rejected one-byte corruptions.

Base commit `bdf0209e0c6575b86b7744231799e5ca62c6ec45`. The FDE at `.eh_frame+0xaa768`
(`.eh_frame_hdr+0x389a4`) covers `[0x2740bd0, 0x2740f37)` (871 bytes)
under the `zR` CIE with no LSDA. The object has matching CIE and FDE
instructions and no `.gcc_except_table` in the target codegen unit.

Only [`target_fn`](src/main.rs) and its jump table(s) are claimed byte-exact.
Rust enum/variant names and the opaque return alternative remain inferred.

## Behavior and evidence

- Accepts `input: &[u8]` (pointer in `RSI`, byte length in `RDX`) and writes the
  two-byte `Parsed(Field)` result `(tag=9, field_code)` to the output slot in `RDI`
  (copied to `RAX`).
- Checks unsigned `(len - 9) <= 13` (`len` in `9..=22`);
  lengths outside that range branch straight to `+0x35e` returning `Parsed(Field::Ignore)` (`(9, 6)`).
- Length 12 branches on first byte `'a'` (`active_epoch`, code 1) vs `'e'` (`epoch_states`, code 0); all other lengths dispatch directly to their unique field block.

| Code | Inferred variant | Accepted key(s) | Result bytes `(+0, +1)` |
| --- | --- | --- | --- |
| 0 | `EpochStates` | `epoch_states` | `(9, 0)` |
| 1 | `ActiveEpoch` | `active_epoch` | `(9, 1)` |
| 2 | `CurEpochState` | `cur_epoch_state` | `(9, 2)` |
| 3 | `CurEpoch` | `cur_epoch` | `(9, 3)` |
| 4 | `EpochDurationSeconds` | `epoch_duration_seconds` | `(9, 4)` |
| 5 | `AllowedValidators` | `allowed_validators` | `(9, 5)` |
| 6 | `Ignore` | default / mismatch (`+0x35e`) | `(9, 6)` |

Total: 6 accepted field/alias names across 6 variants plus default `Ignore`.

## Verification summary

| Artifact | SHA-256 |
| --- | --- |
| Node #115 (`hl-node`) | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Target window `[0x2740bd0, 0x2740f37)` | `746f935b2342e5e923f61bd46451a17896329d5f702c7f9f67128b5376c5316f` |
| Raw rustc `.text.target_fn` | `7d1413e41370fda0e8bd3bc582e146664b44565c1815b7b8eda522441a575833` |
| Placed `.text.target_fn` (0/871 diff) | `746f935b2342e5e923f61bd46451a17896329d5f702c7f9f67128b5376c5316f` |
| Jump table `0x5f4830` (0/56 diff) | `8bdc961cba18346e17e739275b7be82294aca4075e61ac7df2f64ca13f4818c9` |

## Offline reproduction

Uses plain `rustc 1.95.0 (59807616e 2026-04-14)` (`--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16`,
no `layout.py`, no inline asm, no custom LLVM flags):

```sh
sha256sum -c MANIFEST.sha256
python3 replay.py verify /tmp/neon_758_hl/hl-node
```
