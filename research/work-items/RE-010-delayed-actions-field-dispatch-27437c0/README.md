# RE-010 — Delayed-actions serde field-name dispatcher at `0x27437c0`

**0/974 differing bytes** on Linux x86-64 node #115 after placing 1
ELF `R_X86_64_PC32` relocation field(s) in the function. The raw `rustc`
function differs in 4/974 bytes before placement.
The jump-table block at `0x5f4ce4` (`0x5f4ce4` (12 slots, odd len 3..=25 (step 2))) matches
**0/48 differing bytes** across all 12 slots after
placement. The [offline log](offline.log) records 7 passing
Rust tests and two rejected one-byte corruptions.

Base commit `bdf0209e0c6575b86b7744231799e5ca62c6ec45`.
The byte-exact claim covers [`target_fn`](src/main.rs), its jump table(s),
and any referenced `.rodata.cst16` literals. Rust names and types are inferred.
The opaque alternative models an indirect return; this function only writes
the two bytes of `Parsed`.

## Behavior and evidence

`RDI` holds the indirect return slot; `RSI` and `RDX` supply the input slice
pointer and byte length. The function dispatches on length (and sub-tables
where present), verifies the exact input bytes, and stores `Field` discriminant
at `[rax+1]` and outer `FieldResult::Parsed` tag `9` at `[rax]`.

| Inferred `Field` | Accepted name(s) | Result bytes at +0, +1 |
| --- | --- | --- |
| `DelayedActions` | `delayed_actions` | 9, 0 |
| `UserToNDelayedActions` | `user_to_n_delayed_actions` | 9, 1 |
| `Ldb` | `ldb` | 9, 2 |
| `NTotalDelayedActions` | `n_total_delayed_actions` | 9, 3 |
| `MaxNDelayedActions` | `max_n_delayed_actions` | 9, 4 |
| `DelayScale` | `delay_scale` | 9, 5 |
| `Ignore` (default) | any other input | 9, 6 |

The [tests](src/tests.rs) verify every accepted name and alias, tag/offset layout,
empty through one-past-max lengths, exhaustive single-byte substitutions,
all proper prefixes and suffixes, delimited subslices, case/whitespace rejection,
and long padded inputs whose low length bytes match a valid name.

## Frame and RELA verification

[compare.py](compare.py) follows `.eh_frame_hdr+0x38a14` to
`.eh_frame+0xaa874`. The FDE covers `[0x27437c0, 0x2743b8e)`,
matching the 24-byte `zR` CIE and empty augmentation (no LSDA, no
`.gcc_except_table` in the target CGU).

| Section and field | PC32 symbol | Addend | Symbol VA |
| --- | --- | --- | --- |
| `.text.target_fn` +0x17 | `.rodata.target_fn` | -4 | `0x5f4ce4` |
| `.rodata.target_fn` +4i (i = 0..11) | `.text.target_fn` | subtable target + 4i | `0x27437c0` |
| `.eh_frame` +0x20 | `.text.target_fn` | 0 | `0x27437c0` |

| Input | SHA-256 |
| --- | --- |
| Node #115 | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Raw rustc function | `66973dae0db874a4c9c86d40bc86e0dc8a5281a78db569e8cec7997b4a5b6368` |
| Target and placed function | `b1a2fc2fc53239c37e846e4e0471d081724a18230b2cbdccb2737bcfffdc021c` |
| Target and placed jump table(s) | `59e4bdbf5229fcb8b679d3aa9ec8a3fe1c0385984934eb4846301c003f6c0a13` |

## Offline reproduction

Run from this directory with Bash, GNU utilities, Python 3.10+ and a system linker.
[check.sh](check.sh) uses plain `rustc 1.95.0 (59807616e 2026-04-14)` with
`--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16`
(no `layout.py`, no inline assembly).

```sh
sha256sum -c MANIFEST.sha256
python3 replay.py verify /tmp/neon_758_hl/hl-node
```
