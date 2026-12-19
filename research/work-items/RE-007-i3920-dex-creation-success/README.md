# RE-007 #3920: the #115 DEX creation constructor on success, through row construction and boxing

- Component ID: `dex-registry`
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: origin/main (rebased before landing)
- Claim status: observation for every oracle row (the constructor and every
  function it reaches were run from the binary's bytes). Inferences are
  marked: the reading of row `+0x378..+0x510` as the `MainOrHip3` record and
  of the creation-argument fields.
- Scope included: HIP-3 creation constructor FDE `[0x4469de0, 0x446a859)`
  on its success path, now including row construction `0x447edf0` (FDE to
  `0x447f948`), margin-table build `0x3c41b70` (FDE to `0x3c41fcf`) with the
  std `Once` at `.data 0x64fd8f0` and `Once::call` `0x5c87d50`,
  collateral-name copy `0x3c43300` (FDE to `0x3c43434`), fresh-state
  constructor `0x44d9510` (FDE to `0x44d98c9`) and boxing `0x38b4bf0` (FDE to
  `0x38b4ca8`), up to the constructor's `ret`.
- Excluded: the caller `0x2c46270`, which receives the box and pushes the row
  (the commit step); the asset step after it; rejection paths (round 4:
  `RE-007-i3920-dex-creation-limits`); the `cap == 1<<63` short-name niche;
  a null exchange pointer (the `USDC` fallback at `0x3c43375`, not run).

## Question

Round 4 showed every rejection leaves the registry unchanged. What does a
successful creation return, which bytes does it write, and does it change any
existing registry byte before the caller commits?

## Reproduce

```sh
python3 -B research/work-items/RE-007-i3920-dex-creation-success/verify.py --check --self-test
(cd src/dex-registry && CARGO_TARGET_DIR=../../work/target cargo test --offline --locked --test dex_creation_success_emulated)
sh research/work-items/RE-007-i3920-dex-creation-success/mutants.sh
```

`verify.py` checks the target SHA-256 (through `tools/x86_115.py`), the six
FDE extents and the 34 `%fs` sites, runs 22 creations and compares them with
[oracle.tsv](oracle.tsv) and [row-template.txt](row-template.txt) (`--write`
regenerates both). It builds on the round-4 harness (imported from
`RE-007-i3920-dex-creation-limits/verify.py`, same registry and argument
layout) and decodes the new row with the `MainOrHip3` decoder of
`RE-007-i3920-dex-metadata-reader/verify.py`. The binary is never executed.
Only the jemalloc entry points and libc memcpy/memmove/memset/bcmp are Python
stubs; the allocator stub checks every free against its allocation size.
Output: [offline.log](offline.log).

Packet-local machine changes, no edit of `tools/x86_115.py`:

- `%fs`: the 34 `%fs`-prefixed instructions in `0x447edf0` and `0x44d9510`
  (`FS_SITES`) get the ignored `0x2e` prefix instead of `0x64`, `%fs:0` reads
  0, and the 0x20 bytes at `-0x450` hold the `RandomState` keys `k0`, `k1`
  and the initialized flag 1 (as in round 3). An unlisted `%fs` instruction
  stops the run.
- `.data` is a writable copy of the file bytes with the RELATIVE relocations
  applied, fresh for each case. The `Once` at `0x64fd8f0` keeps its file
  value 3 (INCOMPLETE), so its initializer runs from the binary's bytes. The
  `Once` at `0x64f01d8` is set to 0, as in round 4.

## Evidence

Result of the constructor (observed in all 22 cases):

- Status `0x1a2`; `out+0x08` = 0, `out+0x10` = a 0x710-byte box,
  `out+0x18` = the registry argument (RSI). `0x38b4bf0` copies 0x200 bytes of
  fresh state and the 0x510-byte row into the box.
- No existing registry byte changes (row vector, rows, schemas, clearinghouse
  vector header, exchange block, name and collateral stores, token table).
  The new row is not pushed here; the caller `0x2c46270` commits it.
- The argument name and full name buffers are not freed. They move into the
  new schema. After the call every live allocation is owned by the box, the
  schema, the collateral-name copy, the margin table, or `.data` (the `Once`
  table); `verify.py` fails otherwise.
- 8 `RandomState` keys are drawn (`k0` advances by 8): `k0+0..3` in the row
  (`+0x98`, `+0xe0`, `+0x3b0`, `+0x3f8`) and `k0+4..7` in the fresh state.

Row (box `+0x200`), by offset (full qword dump in `row-template.txt`):

- `+0x00` empty vector; `+0x18` String copy of the collateral token's name
  (token table at exchange `+0x20`, stride `0x158`, name `+0x38/+0x40`;
  bounds check against exchange `+0x28`); an empty name gives pointer 1, no
  allocation.
- `+0x30` margin table: one 72-byte entry, leverage `50` (`0x32` at
  `0x3c41bea`), last word = collateral index. `0x3c41b70` reads entry 50
  (`0x64fbf30`) of a `.data` table at `0x64fb8f0` (stride 0x20, 256 entries
  up to the `Once` word) that the `Once` initializer fills; entries 1..255
  each own one 40-byte allocation (255 allocations held by `.data`).
- `+0x50` PDI (= clearinghouse count), `+0x58` collateral index.
- `+0x1c8` f64 0.05, `+0x218` and `+0x2d8` f64 60.0.
- `+0x378..+0x510` the HIP-3 metadata (inference: the `MainOrHip3` layout of
  round 3; the decoder reads it without error in every case). `+0x378` is 0
  here. On the `None`-schema branch (`0x447f2b6`, not run), `0x447edf0`
  writes `0x8000000000000000` there. This confirms the round-4 reading of
  `+0x378 == 1<<63` as Main.
  - limits (`+0x470`) = the 0x30 bytes the creation argument points to at
    `+0x50` (in memory `daily_px_range` first);
  - schema box (`+0x4a0`, 0xb0 bytes): name, full name, deployer, oracle
    updater, no fee recipient, no OI caps; with an oracle updater the
    sub-deployer set holds it under action 9 (`SetOracle`);
  - state: `last_settlement_time` `0xf6401a`/0/0 = 1970-01-01T00:00:00,
    `deploy_time` = the 12 bytes at creation `+0x60`, `n_reserve` 0,
    disabled state 0 (`Na`), `m` 0;
  - backstop map and `df` empty; `ss` absent (`+0x408` =
    `0x8000000000000001`) unless bit 0 of creation `+0x4d` is set, then
    present and empty.
  - constants `+0x4c0` 500000, `+0x4e0` f64 1.0, `+0x4f0`/`+0x4fc`
    `0xf6401a`, `+0x508` 1, `+0x509` 50.

Template invariance: apart from these input-derived words, every qword of
the box equals the `base` case in all 22 runs (column `template` lists the
differing offsets: PDI, collateral, collateral name, deploy time, limits,
`ss`). Box `+0x170` is shown as `U`. It is fresh-state `+0x158`, which
`0x44d96e7` copies from `0x10(%rsp)` of `0x44d9510`. That function does not
write `0x10(%rsp)` before the copy (no store to it in
`[0x44d9510, 0x44d96e7)`). The value in it is left from earlier frames.
The `0xa5` bytes in the template are the interpreter's stack fill, so those
bytes are padding that is never written.

`Once` paths: a second creation on the completed `Once` (state 0, table
kept) gives the same box and metadata as the first.

## Implementation and comparison

`src/dex-registry/src/registry.rs`: new `created_hip3_metadata(schema,
limits, deploy_time, flag_4d) -> MetadataRead`, the metadata established
above. `tests/dex_creation_success_emulated.rs` rebuilds each registry with
`register_main`/`register_hip3`, runs `prepare_registration` (round 4) with
the oracle updater, then `created_hip3_metadata`, and renders the result in
the round-3 text. All 22 rows agree: PDI, collateral, collateral token name,
the whole metadata string, 8 keys, registry unchanged.

Target corruption controls (`--self-test`, one byte each): `0x7a120 ->
0x7a121` at `0x447f530` and `0x32 -> 0x33` at `0x447f591` change the box;
the PDI store displacement `0x50 -> 0x48` at `0x3c433d1` and the token
name-length displacement `0x40 -> 0x48` at `0x3c43338` change the
clearinghouse column; the deploy-time store `0x45c -> 0x45b` at `0x447f701`
changes the metadata. A changed oracle row is detected.

Rust mutation controls (`mutants.sh`, temporary copies only). Each of five
edits to `registry.rs` fails the replay: the `ss` condition inverted;
`last_settlement_time` set to the deploy time; disabled state 1; the oracle
updater granted as action 7; PDI + 1.

## Results and limitations

- Behavior: on success the constructor returns a boxed new row and changes
  no existing registry byte. The new row's metadata and its PDI, collateral
  and collateral name agree with `prepare_registration` +
  `created_hip3_metadata` on all 22 cases.
- Not established: what the 72-byte margin entry's other words and the
  fresh-state block mean; the clearinghouse words other than those listed;
  the commit in `0x2c46270` (push of the box contents, the recheck of the
  PDI, the asset step) and whether it leaves the other rows unchanged.
- No byte window, no identity credit, no gate change.
- Next question: run `0x2c46270` on the `PrepareNew` route with this box and
  check that the only registry change is the appended row and clearinghouse.
