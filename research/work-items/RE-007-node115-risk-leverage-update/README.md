# RE-007: node #115 0x44831a0 leverage update (relocation-qualified)

Target: Linux x86-64 node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`),
complete `.eh_frame` FDE `0x44831a0..0x44834f3` (851 B), ten direct callers.
Clean-room source: `src/node115-risk-leverage-update` (MIT, `#![forbid(unsafe_code)]`, indexmap 2.10.0 /
hashbrown 0.15.4 / equivalent 1.0.2 vendored locally, zero `crates.io` registry entries).

Run `python3 research/work-items/RE-007-node115-risk-leverage-update/verify.py` (offline check of the
committed body, relocations, and 3/3 negative corruption controls) or `--rebuild` (cargo/rustc 1.95.0,
rebuilds twice and requires byte-identical output). Raw verification output is archived in `offline.log`.

## Result

- **Whole-FDE relocation-qualified match:** `851/851 B` (`0` non-relocation differences across all
  `799/799` non-relocation bytes; `13` compiler-emitted ELF relocations = `52 B`; `3/3` negative
  corruption controls — free-byte flip, 1-byte shifted window, empty relocation list — rejected).
- **Eliminates extent mismatch `node115-risk-leverage-update-44831a0` (`1,125 B -> 851/851 B`).**

## Observations (from target bytes, checked by verify.py)

- Direct calls: `0x4717860` (`IndexMap<[u8; 20], _>::get_mut`), `0x47172c0` (`IndexMap::hash` for
  `u64`), `0x3ed2d10` (`IndexMapCore<u64, _>::get_index_of`); all three are registered vendored windows.
- GOT calls: four to the quantity overflow sink `0x4524e40`, one to `panic_bounds_check` `0x1680cbf`.
- Panic/report locations: `l1/src/qtys/impl_ntl.rs:26:1`, `l1/src/qtys/mod.rs:833:1`,
  `l1/src/qtys/impl_sz.rs:9:1` (twice), vendored `indexmap/src/map.rs:820:30`.
- Position bucket is `0x48` bytes with value first (hash `+0x38`, key `+0x40`); value fields read at
  `+0x00`, `+0x08`, `+0x10`, `+0x18`/`+0x20` (selected by sign of size), `+0x28` (signed size) and
  `+0x30` (u32 leverage). Aggregate is the `u64` at `+0x48` of the user map value.

## Key codegen findings that closed the extent mismatch

1. Outlining `IndexMap::hash` (`0x47172c0`) and `IndexMapCore::get_index_of` (`0x3ed2d10`) while
   keeping `IndexMap::get_mut` inlined requires `codegen-units = 1` and sibling `entry()` /
   `raw_entry_v1()` callers on the position map (same mechanism as `RE-007-node115-risk-indexmap-lookups`).
2. `q = NonZeroU64::new(v1 / cap)` reproduces the exact post-division `cmp r8, r15; seta al; or al, cl`
   check alongside `cap == 0 || cap > v1`.
3. `Ntl::add` (`Add` + `AddAssign` returning `self.0.saturating_add(rhs.0)` after alert) and
   `Pos::margin()` dividing each margin before storing the new leverage reproduce the exact
   control-flow graph and register allocation (`sub rsp, 0x28`).

## Inferences and scope limits

- Names, field semantics, and `NonZeroU32` / `NonZeroU64` types are inferences.
- Sibling harness functions (`other_get`, `sib_entry`, `sib_raw`, `anchor`) are a build device to
  match whole-program inlining decisions, not a claim about the original module layout.
- Relocation-level qualification is proven; independent relocation placement (`raw-equal`) and
  `mod.rs:833` line number reproduction are out of scope of this packet.

## RE-001 #3929 replay repair (2026-12-17)

Bounded blocker: `tests/test_risk_leverage_update_115.py` failed all three tests
on Linux x86-64 at `19f8801cc3b7e7a1003c35c68c6a5b4f43b4651e`.
The test, every packet file, all eleven recorded reconstruction source inputs,
and this window's registry entry were compared with Git objects at the reported
failure pin `7b56eb22394aebca03c9651c4c6216119fa96d0e`: all identical.
That pin already contains the 851-byte promotion. The historical 1,125-byte
negative result above remains historical; it is not the current replay result.
No body, source, original result, relocation record or registry entry was edited.

Exact failure command:

```sh
python3 -B -m unittest discover -s tests -p test_risk_leverage_update_115.py -v
```

Observed before repair: `Ran 3 tests ... FAILED (failures=3)`.
The committed-body assertion expected the obsolete `extent mismatch` output;
the window assertion rejected `851 == 851`; `--rebuild` reported
`ValueError: records.json drift`. A fresh `measure()` rebuilt twice identically,
reproduced the target comparison and rejected all three negative controls.
Its complete JSON diff had only one changed field:

```text
symbol: _ZN18leverage_update_l115update_leverage17h2a5e6df0c030ef9fE (retained)
symbol: _ZN18leverage_update_l115update_leverage17hfa25ff4de37c56e8E (replay)
```

To check path sensitivity, copied this source crate under ignored
`work/replay18-risk-leverage/src/node115-risk-leverage-update`, retaining its
unchanged vendored dependency paths via a symlink, and called the same `build()`
with that crate path. Rust 1.95.0 / LLVM 22.1.2 produced:

```text
alternate symbol _ZN18leverage_update_l115update_leverage17h74a4e2e0509208d2E
body equal True
relocations equal True
```

Repair: compare the complete rebuilt record after normalizing only the 16-hex
legacy Rust disambiguator of this exact function name. Both names must match
that exact grammar. Body bytes, relocation symbols, all source hashes and every
other record field remain exact; repeated builds still compare full symbols.
The tests now assert the validated promotion and its registry binding, retaining
the original bounds and direct-call checks. Added controls reject body changes,
a different function name, old extent, target digest corruption, removed
relocations, changed control results and changed relocation symbols.

Validation on the same target and compiler:

```sh
python3 -B research/work-items/RE-007-node115-risk-leverage-update/verify.py --rebuild
python3 -B -m unittest discover -s tests -p test_risk_leverage_update_115.py -v
```

```text
RE-007-node115-risk-leverage-update a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 0x44831a0..0x44834f3: relocation-qualified 851/851 B (13 relocs = 52 B, 799/799 non-reloc equal, 0 diffs, 3/3 negative controls rejected), rebuilt twice identical
Ran 4 tests in 4.075s
OK
```

`make doctor` reported static analysis ready; whole-node exact reconstruction
remains unavailable. Existing unwind/FDE indexes were present and not regenerated.
The original scope limits remain: this is a relocation-qualified isolated FDE,
not raw equality or whole-node equivalence. Captured code was never executed.
