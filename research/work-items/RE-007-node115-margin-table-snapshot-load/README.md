# RE-007: node #115 state load rebuilds custom margin tables without the registration validator

- Component ID: `risk` (task RE-007, acceptance issue #3916)
- Target release and full SHA-256: Linux x86-64 `hl-node` #115, 105,896,032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: repository base `83b6521d4`; no upstream source used
- Claim status: observations are instruction bytes, decodes, relocation slots,
  `.rodata` strings and whole-`.text` reference scans, plus results of running
  the target's own bytes in `tools/x86_115.py`. All are re-derived by
  `verify.py`. Type and field names (`MarginTableSerde`, `MarginTierSerde`,
  `PerpMeta`, `marginTableIdToMarginTable`) are observed strings. Which string
  belongs to which offset is an inference, marked below.
- Scope included: the conversion `0x3896d80` and its callees `0x3db1790`,
  `0x37c0740`, `0x3cc5bd0` and `0x3d9a120`; the ten value readers that call it;
  the table-ID map builder `0x2da0cd0` and its two instruction-identical twins;
  the thirteen ID-map readers; the `PerpMeta` field offsets from the sequence
  visitor `0x18039c0`; the resolver `0x3c43150` with its search `0x4556c50`
  run on a loaded map, and the references to the seed `0x3c41b70` (R, added
  after review).
- Scope excluded: tree builds above 64 rows (`0x387b360`, `0x23aa350`, not
  emulated), the sort used for 21 or more rows (slot `0x64e9120`), any
  post-load pass over the map other than the validator, and the asset-side
  table-ID writers.

[`RE-007-node115-margin-table-registration`](../RE-007-node115-margin-table-registration/)
showed that registration stores only validated tables. It left open whether
state loading rebuilds the custom map at `PerpMeta+0x30` without that
validator. It does: loaded tables carry none of the registration invariants
except a nonzero leverage in the JSON readers and unique table IDs.

## Reproduce

Linux, Python 3.12.3, Capstone 5.0.7, NumPy 2.3.5, rustc 1.95.0, from the
repository root with the target materialized. No process is started from the
target. `emulate.py` interprets target instructions in `tools/x86_115.py`.
It models only malloc (slot `0x64df480`), free (`0x64df4a0`), the
reallocation slot `0x64df588` (called as pointer and new size), and the
`memcpy`/`memmove` imports (`0x64df508`, `0x64df568`). For the resolver runs
it also turns the unwrap-failure slot `0x64df830` into a recorded panic and
sets the built-in LazyLock state (R2).

```sh
D=research/work-items/RE-007-node115-margin-table-snapshot-load
python3 "$D/verify.py"          # 0 problems, 86 anchors, 15+8+2 vectors, 18/18 controls
python3 "$D/emulate.py" --rust  # the vector block in the Rust test
sha256sum -c "$D/MANIFEST.sha256"
CARGO_TARGET_DIR=work/target/risk-exchange cargo test --offline --locked \
  --manifest-path src/clearinghouse/Cargo.toml
```

A full `verify.py` run takes about 35 s with a 1.7 GB peak.

## Evidence

Claim IDs match `verify.py`. All addresses are link-time VAs.

### C: one conversion, no validation

- C0 (census). `0x3896d80` has no rel32 reference. Its only RELATIVE slot is
  GOT `0x64e4ce8`, which has exactly ten code users, one in each value reader:
  `0x1dbbaf0`, `0x1de1620`, `0x274f2a0`, `0x2796500`, `0x37426b0`,
  `0x38b6670`, `0x3f4a540`, `0x3f78ce0`, `0x4d72020` and `0x596f890`. Each
  reader first calls a visitor of `struct MarginTableSerde with 3 elements`.
  Five copies of that string, at `0x5cade7`, `0x5d4463`, `0x7956b3`,
  `0x7c3fbc` and `0x910a10`, each have one expecting slot. Every caller of
  their visitors is one of the ten readers or the sibling visitor.
- C1. `0x3896d80` moves the description (+0..+0x18) and the third word (+0x30)
  to output +0 and +0x38. It writes the tier map returned by
  `0x3db1790`/`0x3cc5bd0` to +0x18..+0x38 and frees the 24-byte tier
  vector. Its complete call set is {`0x3db1790`, `0x3cc5bd0`, free slot,
  unwind resume}. It has no error return.
- C2. `0x37c0740`, the only fold of `0x3db1790`, makes one 40-byte row per
  snapshot tier, in snapshot order. Row +0 is the bound (tier +0). Row +8 is 1
  and row +0x10 is the next tier's bound when a next tier exists; otherwise
  both are 0. Row +0x18 is the deduction (tier +8). Row +0x20 is the leverage
  byte (tier +0x10). The fold makes no call. Its twelve `cmp`/`test`
  instructions use only iterator registers, never the value registers `r13`,
  `rbp` or `r8` (`fold_flag_setters` in `records.json`).
- C3. `0x3cc5bd0` sorts by bound: insertion sort `0x4370370` for 2..20 rows,
  slot `0x64e9120` otherwise. Then `0x3d9a120` collapses equal bounds,
  swapping the later row's value into the kept slot, so the last duplicate
  wins. Up to 64 rows stay flat (`cmp rdx, 0x40` at `0x3cc5c0e`); more become
  a tree (`0x387b360`). Its other caller is the built-in initializer
  `0x38dfb50`.
- C4 (census). The validator `0x469be20` still has no rel32 reference. Its
  only slot, `0x64e6b18`, still has the seven registration users. None of
  them is in a loader function: the conversion bodies, the readers, the
  builders or the ID-map readers.

### B: the table-ID map builder accepts any IDs

- B1. `0x2da0cd0` sorts the 72-byte (u32 ID, table) pairs by ID: `0x26c7270`
  for 2..20 entries, slot `0x64e8270` otherwise. Any two equal neighbouring IDs
  (`cmp edx, dword ptr [rcx + 0x48]` at `0x2da0d1b`) return tag
  `0x8000000000000001` (`0x2da0d24..0x2da0d31`) after dropping the vector.
  Otherwise it builds a flat map for up to 64 entries (`0x24d49f0`) or a tree
  (`0x23aa350`). The function has exactly five `cmp` instructions: length
  >= 2, the scan bound, the ID equality, length <= 64 and length < 21. Its
  two `test rax, rax` guard frees. None tests an ID against 50/51 or a count
  against 100.
- B2. `0x3cb6450` and `0x4dbb260` are both 442 bytes and instruction-identical
  to `0x2da0cd0` once absolute targets are masked. The three builders have
  thirteen callers, which are the ID-map readers. The readers report the
  duplicate tag with `"duplicate key"` (13 bytes; `0x2796949`, `0x3742aaf`).
  `0x3778e00`, which calls the `0x3f78ce0` reader, also uses `0x3cb6450`.

### P: the map is `PerpMeta+0x30`

- P1. The 5-element `PerpMeta` sequence visitor `0x18039c0` (expecting slot
  `0x641d0a0` -> `"struct PerpMeta with 5 elements"`) builds its Ok value
  this way. Element 2's result has an Err flag dword (`cmp eax, 1` at
  `0x1803b1a`) and a 32-byte value. That value is stored at out+0x30..+0x50
  (`0x1803cc1`, `0x1803cc6`). Element 1 goes to +0x50 (`0x1803cd7`), element
  3 to +0x58 (`0x1803cdb`), element 0 to +0 (`0x1803caa`) and element 4's
  first word to +0x18 (`0x1803ccb`).
- P2. The `PerpMeta` map visitor `0x1c3a7f0` calls `0x1923c70`. Its result
  has the same Err-flag shape (`cmp eax, 1` at `0x1c3ac9b`). `0x1923c70`
  reaches the builder through `0x2796500`. The JSON visitor `0x1effb60`
  reaches it through `0x2d69620` and then `0x27969d0`/`0x2816410`.

Inference: the field-name strings just before `"struct PerpMeta with 5
elements"` read `marginTableIdToMarginTable`, `collateralToken`,
`collateralTokenName` (from `0x5c8df4`). By position they match elements 2,
3 and 4, so element 2 is `marginTableIdToMarginTable`.
It is the map that the resolver and insert read at store+0x30 (count at
+0x48). The element-3 word at +0x58 is the default metadata word. The resolver
copies it for built-ins, and shape-B registrations pass it to the validator.

### N: leverage in the JSON readers

- N1. The JSON `MarginTierSerde` visitors call the nonzero-u8 decoders
  `0x1e23ec0` (`0x1ecd9c3`, `0x1ecda99`) and `0x3fbc390` (`0x40e3b70`,
  `0x40e3c40`). The prior packet found that these accept only 1..=255. The
  other three visitor families do not reach a known nonzero decoder within
  two direct calls. The Rust model keeps `NonZeroU8` on the type-level
  inference that one Rust field type serves all formats.

### E: emulated vectors

`emulate.py` runs `0x3896d80` on 15 inputs and `0x2da0cd0` on 8 ID lists.
Selected results:

| Input tiers (bound, leverage, deduction) | Stored rows (bound, has-next, next, deduction, leverage) |
| --- | --- |
| none | none (empty flat map) |
| (5, 3, 7) | (5, 0, 0, 7, 3) |
| (0, 200, 0) | (0, 0, 0, 0, 200) |
| (0, 10, 0), (100, 20, 0) | (0, 1, 100, 0, 10), (100, 0, 0, 0, 20) |
| (100, 10, 1), (0, 20, 2) | (0, 0, 0, 2, 20), (100, 1, 0, 1, 10) |
| (0, 10, 1), (0, 20, 2) | (0, 0, 0, 2, 20) |

Each input above would fail registration. A five-tier list and a 300-byte
description convert unchanged. The ID builder accepts `[0, 1, 49, 50, 51,
u32::MAX]` and sorts `[100, 3, 77]`. It rejects `[51, 51]` and
`[60, 52, 60]`.

### R: the resolver on a loaded map (added after review)

Correction: the first version of this packet said that loaded IDs below 51
resolve to built-ins. The resolver's bound is 50, so a loaded ID 50 is served
from the map. The text in "Implementation and comparison" is corrected below.

- R1. `cmp edx, 0x32` at `0x3c4315d` and `jae 0x3c43191` at `0x3c43160`
  send IDs >= 50 to the map arm (`lea rax, [rsi + 0x30]` at `0x3c43217`,
  search `0x4556c50` at `0x3c4322c`). The arm returns value+0x18 as the tiers
  (`0x3c43272`), with value = entry+8 (`0x3c43265`) and metadata at value+0x38
  (`0x3c43276`). IDs below 50 take the built-in arm. It returns row
  `0x64fb8f0 + 32 * ID` (`0x3c4317b`, `shl r14, 5` at `0x3c43177`), name
  pointer 1 with length 0 (`0x3c43185`), and the store's +0x58 word
  (`0x3c43162`). The resolver calls only the search, the LazyLock slot
  `0x64df9f0` and the unwrap-failure slot `0x64df830` (`0x3c432ee`).
- R2 (emulated). `emulate.py` converts the tables with `0x3896d80`, builds
  their map with `0x2da0cd0`, puts it at store+0x30 and runs `0x3c43150` and
  `0x4556c50`. The image holds 3 in the built-in LazyLock state dword
  `0x64fd8f0` (read at `0x3c43169`). The harness sets it to 0, so the built-in
  arm returns its row pointer without running the initializer. Only the arm
  taken and the returned pointers are claimed.

  | Loaded IDs | 0 | 7 | 49 | 50 | 51 | `u32::MAX` |
  | --- | --- | --- | --- | --- | --- | --- |
  | 0, 7, 50 | built-in | built-in | built-in | loaded table | panic | panic |
  | 0, 7 | built-in | built-in | built-in | panic | panic | panic |

  The loaded ID-50 table has the tier (7, 200, 0), which fails registration
  rules V5 and V6. The resolver returns it as stored: rows (7, 0, 0, 0, 200),
  name length 5 and metadata 3, all borrowed from the map entry.
- S1. The seed `0x3c41b70` stores its table under key 50 (`mov ecx, 0x32` at
  `0x3c41bea`; `0x3c41d08`). Its only reference is slot `0x64e9658`. The one
  user of that slot is in FDE `0x447edf0`, which is not one of the loader
  functions above.

Inference: when the map is loaded, key 50 holds whatever the state supplies
under ID 50, or nothing. The loader functions do not insert the seed that
registration keeps there. A post-load pass that re-seeds key 50 is not
excluded. The resolver never returns loaded tables with IDs below 50.

## Implementation and comparison

New module `src/clearinghouse/src/margin_table_snapshot.rs`:
`MarginTierSerde`, `MarginTableSerde`, `table_from_snapshot` (C1–C3),
`custom_tables_from_snapshot` (B1), `SNAPSHOT_FLAT_MAX` (bound to both `0x40`
immediates) and `DUPLICATE_KEY`. It produces the existing `StoredTable` and
`CustomTables`, so `margin_resolver::resolve` consumes loaded tables directly.
`tests/margin_table_snapshot.rs` holds the emulated vector block, which
`verify.py` regenerates and compares byte for byte. It also checks:

- that six loaded tables resolve while `validate_margin_table` rejects them;
- the resolver arms emulated in R2, for both loaded maps;
- that loaded IDs below 50 are kept but resolve to built-ins, while a loaded
  ID 50 with first bound 7 and leverage 200 is returned unvalidated. The first
  version said "below 51" here and in the test name; R1 corrects both;
- that 150 tables load as a tree.

No compiled function is compared with the target and no byte window is claimed.

## Results and limitations

`verify.py` checks 86 anchors, 4 strings, 25 vectors, the call sets and caller
sets above, and the Rust binding. It rejects 18 of 18 controls, each by the
problem it targets:

- one flipped byte per claim group: the anchor at the flipped VA;
- a planted direct validator call in `0x3896d80`: "validator reached other
  than through its one slot";
- a planted validator-slot call in `0x2da0cd0`: "a loader FDE calls the
  validator";
- the dedup branch inverted, under emulation of the conversion only: its
  vectors differ;
- the duplicate-ID branch inverted, under emulation of the ID-map builder
  only: distinct ID sets come back as duplicates;
- the resolver bound moved from 50 to 51 (`0x3c4315f`), under emulation of
  the resolver part only: its query results differ;
- a changed vector: the Rust block differs;
- a changed threshold: the Rust binding and the constants check;
- a changed loaded ID-50 row: the Rust block and the ID-50 result check.

Review finding 3 (on `2502d0975`): the image controls used to fail the target
digest as well, so they stayed rejected even with every claim check removed,
and the duplicate-ID control was decided by a halt in the resolver harness.
The image controls now run with the target identity pinned and must hit their
own problem; with `problems_in` reduced to the digest check, all 12 go
unrejected (and so does the threshold control, which also needs the constants
check). `emulate.run` takes the parts to run, and each emulation control
compares only its own part; a halt counts as not rejected.

The crate passes its unit and integration tests. With the model's bound moved
to `id < 51`, both resolver tests fail. No acceptance gate changes.

Consequence for the Rust: code that reads custom tables must not assume a first
bound of 0, one to three tiers, leverage <= 50 or decreasing leverage,
coherent next-bound links, registration deductions, IDs above 50 or at most
100 tables. Tables that came from state can break all of these. A loaded ID 50
takes the seed's key and resolves unvalidated. A loaded map without ID 50
makes resolving 50 panic (R2). Of the update-leverage gate's
premises, nonzero leverage still holds for the JSON readers (N1), but a tier at key 0 does not, and
an empty loaded table reaches the `first_tier` panic.

Unresolved:

- Inputs of 21 or more tiers or IDs use the slot sorts, which were not
  emulated. The model assumes a stable sort there.
- Tree builds above 64 entries were not emulated.
- The non-JSON tier visitors' leverage decoder is not path-checked (N1).
- A post-load pass with its own checks is not excluded. Only the registration
  validator is excluded. Such a pass could also re-insert the seed at key 50.
- The resolver's tree arm (more than 64 loaded tables) and the built-in
  initializer were not run in R2.
- The field-name-to-offset mapping in P is an inference.

Next question: can any writer store margin-table ID 0, or an ID with no
table, for an asset? The candidates are the registration parameter at
`params+0x30`, `setMarginTableIds`, and the `PerpAssetInfo.marginTableId`
state field. Rule 5 at `0x3c4226b` checks only IDs >= 50.
