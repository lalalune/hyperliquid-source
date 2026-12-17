# RE-007: do the node #115 clearinghouse position readers rebuild from independent Rust?

- Component ID: `risk` (task RE-007, acceptance issue #3916)
- Target release and full SHA-256: Linux x86-64 `hl-node` #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: none; no upstream source was used
- Claim status: observation (bytes, offsets, call targets); inference (names)
- Scope included: complete FDEs `0x44895f0..0x44896ed` (253 B),
  `0x446bcd0..0x446bdcd` (253 B) and `0x448a370..0x448a475` (261 B)
- Scope excluded: callees, callers, and every other position function

## Reproduce

Linux x86-64, repository root, no network. The captured node is never run.

```
python3 research/work-items/RE-007-node115-risk-position-readers/verify.py
python3 research/work-items/RE-007-node115-risk-position-readers/verify.py --rebuild --report
python3 -m pytest -q tests/test_risk_position_readers_115.py
```

`--rebuild` needs `rustc 1.95.0 (59807616e 2026-04-14)` and a system linker.
The recipe (`records.json` `flags`) links the `bin` with rustc's default
crate-local ThinLTO over 16 codegen units and reads the post-ThinLTO objects
back with `-C save-temps`. The linked reference program is not executed.
`comparison.txt` is the saved output of the second command.

## Evidence

Addresses are virtual addresses in `.text`; each window is the complete
`.eh_frame` FDE at its start address (`verify.py` parses the FDE).

All three functions call `0x4716be0(self + 0x60, user)` for an optional
user-state pointer and fall back to the 120-byte `LazyLock` static
`0x64fda80` (`Once` at `0x64fdaf8`). The user state starts with a
two-representation map keyed by asset: capacity `i64::MIN` selects a B-tree
searched by the out-of-line `0x35be560` (64-byte values at node offset 0,
keys at `+0x2c8`); otherwise a ring of 72-byte pairs searched by `0x455cb20`.

- `0x44895f0` and `0x446bcd0` return the 64-bit field at position `+0x10`,
  or 0. `0x44881b0` compares that same field with a sign-adjusted size, so it
  is the signed size.
- `0x448a370` takes `(self, asset, user)` and returns `Some(field +0x30)`.

Attribution to `risk`: the fallback static is also used by `0x447fe90`,
which carries `l1/src/clearinghouse/clearinghouse.rs:1224` and `:1270`.

## Implementation and comparison

Rust: `src/node115-risk-position-readers/main.rs`, no dependencies,
`#![forbid(unsafe_code)]`.

| Window | Bytes | Raw-equal | Relocation-field bytes | Other differences |
|---|---:|---:|---:|---:|
| `0x44895f0` `user_szi` | 253 | 217 | 40 | 0 |
| `0x446bcd0` `user_szi` (second copy) | 253 | 215 | 40 | 0 |
| `0x448a370` `user_position_f30` | 261 | 225 | 40 | 0 |

One built `user_szi` body is compared with both target copies. Every
differing byte is in a PC32, PLT32 or GOTPCREL field; each built symbol
resolves to one node #115 address across all sites. Nine negative controls
are rejected (flipped byte, shifted window, no mask, per window).

Build parameter that matters: `-C llvm-args=-import-instr-limit=40`. Node
#115 inlines `BTreeMap::get` into these readers but calls the tree search
`0x35be560` out of line. The rebuild reproduces that only when ThinLTO does
not import the search into the readers' unit. Negative results: the
single-object recipe and the default import limit both inline the search
(326 B for `0x44895f0`); a global `-inline-threshold` has no setting that
keeps `get` inline and the search out of line. The flag stands in for the
whole-program ThinLTO import decision; it is not a recovered build setting.

## Results and limitations

`records.json` `summary`: 3 of 3 windows relocation-qualified, 0 raw-equal,
767 target bytes, 657 raw-equal bytes, 120 relocation-field bytes, 0
non-relocation differences.

- `0x4716be0` is a placeholder; `0x35be560` and `0x455cb20` are separately
  registered `foundation` windows and are not claimed here.
- The unit of position `+0x30` is unknown. Names are inferred.
- Not matched, left open: `0x44881b0` (335 B, signed-size equality; my build
  is 328 B and differs only in where the `unwrap` failure block is placed)
  and `0x448b970` (93 B, zero size and default-leverage test; 92 B built,
  the leverage tag is handled as a boolean in the target but not in mine).
- No gate is requested. `identity` for `risk` stays open.

Next question: what source shape makes rustc place the `Result::unwrap`
failure block of `0x44881b0` between the two lookup paths?
