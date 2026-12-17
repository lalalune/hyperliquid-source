# RE-007: do two node #115 spot balance guards rebuild from independent Rust?

- Component ID: `risk` (task RE-007, acceptance issue #3916)
- Target release and full SHA-256: Linux x86-64 `hl-node` #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: none; no upstream source was used
- Claim status: observation (bytes, offsets, constants, call targets);
  inference (function, field and error names)
- Scope included: the two complete FDEs `0x3bf4fa0..0x3bf511a` (378 B) and
  `0x3bf4950..0x3bf4af8` (424 B)
- Scope excluded: their callees, their callers, the user-state map layout
  beyond the fields read, and every other `SpotClearinghouse` function

## Reproduce

Linux x86-64, repository root, no network, the captured node is never run.

```
python3 research/work-items/RE-007-node115-risk-spot-balance-guards/verify.py
python3 research/work-items/RE-007-node115-risk-spot-balance-guards/verify.py --rebuild --report
python3 -m pytest -q tests/test_risk_spot_balance_guards_115.py
```

The first command needs only Python. `--rebuild` needs
`rustc 1.95.0 (59807616e 2026-04-14)` through `rustup`. The recipe is in
`records.json` under `flags`: `opaque/lib.rs` as an rlib, then `main.rs` as a
PIE `bin` object with `-C opt-level=3 -C overflow-checks=yes
-C codegen-units=1 --emit=obj`. `comparison.txt` is the saved output of the
second command. `target-disassembly.txt` is `objdump -d -M intel` of the two
target extents.

## Evidence

Addresses are virtual addresses in `.text`. Each window is the complete
`.eh_frame` FDE whose initial location is the start address; `verify.py`
parses `.eh_frame_hdr` and the FDE itself instead of trusting an index file.

Both functions take `(self, user: &[u8; 20], token, wei)`:

1. `0x4716cc0(self + 0x370, user)` returns an optional user-state pointer.
   When absent, the 80-byte `LazyLock` static at `0x64fd958` (its `Once` at
   `0x64fd9a8`) is used. The registered risk window `0x3bf4c30` uses the same
   map and static.
2. The user state starts with a two-representation ordered map keyed by token:
   capacity `i64::MIN` selects a B-tree (root `+0x8`, height `+0x10`, 8-byte
   keys, 24-byte values, node length at `+0x16a`, edges at `+0x170`);
   otherwise a ring of 32-byte `(token, balance)` pairs searched by
   `0x45584b0`. A missing token reads as `total = hold = 0`.
3. `0x3bf4fa0` returns `hold + wei <= total`, and false when the sum
   overflows `u64`.
4. `0x3bf4950` computes `total - hold`. On underflow it calls GOT slot
   `0x64e4ea8` with integer `0` and `Location` `0x6487478`
   (`l1/src/qtys/impl_wei.rs:6:1`) and continues with `0`. It then writes
   `Err(0x14)` when `wei` exceeds the result, else `Ok(result)`. It returns
   through a hidden pointer but does not copy that pointer to `rax`. The
   rebuild reproduces this only when the function is private and called from
   the same unit; its two callers are `0x3bf2be0` and `0x3bf4430`.

Attribution to `risk`: both functions sit inside the code range whose panic
locations name `l1/src/spot_clearinghouse/*`, and `0x3bf2be0` carries
`l1/src/spot_clearinghouse/impl_outcome.rs:555`. No direct caller of
`0x3bf4fa0` was found by an `e8`/`e9` rel32 scan of `.text`; its callers are
unresolved.

## Implementation and comparison

Rust: `src/node115-risk-spot-balance-guards/main.rs` (reconstruction) and
`opaque/lib.rs` (call boundary). No dependencies, `#![forbid(unsafe_code)]`.

| Window | Bytes | Raw-equal | Relocation-field bytes | Other differences |
|---|---:|---:|---:|---:|
| `0x3bf4fa0` `spot_hold_fits_total` | 378 | 344 | 36 (9 fields) | 0 |
| `0x3bf4950` `spot_available_covering` | 424 | 383 | 44 (11 fields) | 0 |

Every differing byte lies in a four-byte PC32, PLT32 or GOTPCREL field of the
built object (unresolved, so zero) against the linked target. No relaxation is
needed. `verify.py` also resolves each masked target field to an address and
requires every site of one built symbol to select one node #115 address
(for example all six sites of the fallback static resolve to `0x64fd958`).

Negative controls (6, all rejected): one flipped non-relocation byte per
window, the target window shifted by one byte, and comparison without the
relocation mask. Two builds from different temporary directories give
identical bodies (`--rebuild`).

What shaped the match, recorded because it is a result about the original
source: the balance read only matches as a separately inlined
`balance(token) -> copied or default` helper (plain `#[inline]`), and the
overflow test only matches as `checked_add(..).map(..).unwrap_or(false)`.
Negative result: writing the lookup and default inline in the caller gives a
452-byte body for `0x3bf4950` instead of 424.

## Results and limitations

`records.json` `summary`: 2 of 2 windows relocation-qualified, 0 raw-equal,
802 target bytes, 727 raw-equal bytes, 80 relocation-field bytes, 0
non-relocation differences.

- Callees are not reconstructed here: `0x4716cc0` (user-state lookup) and the
  reporter behind GOT `0x64e4ea8` are placeholders. `0x45584b0` is written as
  a real ring search only so the compiler sees a read-only callee; its own
  window is already registered under `foundation` and is not claimed here.
- The reporter's argument type is not established beyond "integer zero".
- Names are inferred. The object is unlinked, so this is not a whole-program
  ThinLTO reproduction and says nothing about symbol placement.
- No gate is requested. `identity` for `risk` stays open.

Next question: `0x3bf4b00` (293 B) raises `hold` by `wei` under the same
`hold + wei <= total` rule but reaches the user state through
`IndexMap::entry`; does it rebuild against indexmap 2.7.1 / hashbrown 0.15.2?
