# RE-007 #3920: what the #115 DEX creation constructor does on a second create, at the DEX limit and with a taken name

- Component ID: `dex-registry`
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: origin/main (rebased before landing)
- Claim status: observation for every oracle row (the constructor and its
  callees were run from the binary's bytes). Inferences are marked: the row
  layout of the synthetic registries, and the reading of the Main row by the
  `+0x378 == 1<<63` niche.
- Scope included: HIP-3 creation constructor FDE `[0x4469de0, 0x446a859)`
  (2,681 bytes), up to its call through GOT `0x64eaaa0` (`0x447edf0`, row
  construction), and everything it calls before that point: single-DEX scan
  `0x446b170` (FDE to `0x446b2e5`), collateral collection `0x3d71740`,
  short-name validator `0x446ab10`, name-status text `0x446a860`,
  duplicate-name check `0x446a8e0` (FDE to `0x446ab09`) with `str::contains`
  `0x43cd5b0`, name lookup `0x446af70` (FDE to `0x446b06e`) and `0x37c1a00`,
  and `alloc::fmt::format`.
- Excluded: row construction `0x447edf0` and everything after it (the push of
  the new row in `0x2c46270`, the asset step `0x38b4bf0`); the oracle-updater
  branch (`+0x38` set); the caller `0x2c46270` and the route lookup that
  selects `PrepareNew`.

## Question

Issue #3920 asks for vectors for creating a DEX twice and for reaching the
DEX limit, and for a check that no other DEX changes. What does #115 return
when a deployer creates a second DEX, when a new DEX takes an existing name,
and when the registry is at its limit? Does any existing registry byte change
on these paths?

## Reproduce

```sh
python3 -B research/work-items/RE-007-i3920-dex-creation-limits/verify.py --check
python3 -B research/work-items/RE-007-i3920-dex-creation-limits/verify.py --self-test
(cd src/dex-registry && CARGO_TARGET_DIR=../../work/target cargo test --offline --locked --test dex_creation_limits_emulated)
sh research/work-items/RE-007-i3920-dex-creation-limits/mutants.sh
```

`verify.py` checks the target SHA-256 (through `tools/x86_115.py`) and the
four FDE extents, runs the constructor on 97 crafted registries and compares
with [oracle.tsv](oracle.tsv) (`--write` regenerates it). The binary is never
executed. Every call into `.text` is interpreted from the binary's bytes;
only the jemalloc entry points (GOT `0x64df480`/`0x64df4a0`/`0x64df588`/
`0x64df598`) and the libc memcpy/memmove/memset/bcmp imports are Python
stubs. The allocator stub checks each free against its allocation size. The
run stops at the call to `0x447edf0`; the oracle writes this as `reached`
with the PDI in RDX at that call. Output of all four commands:
[offline.log](offline.log).

One static is set: the std futex `Once` state at `.data 0x64f01d8` (file
value 3, INCOMPLETE) is read as 0 (COMPLETE), as after its first use.
`0x446b170` calls `Once::call` (`0x64df9f0`) only when the state is nonzero.
Both branches then build the same 26-byte message.

Call set-up (observed from the loads in `0x4469de0` and `0x446b170`):
RDI = result; RSI = two pointers, `[0]` to the clearinghouse vector (only its
length at `+0x10` is read before row construction), `[1]` to the PerpDex row
vector (`cap, ptr, len`, stride `0x510`). Each row: `+0x378` qword
(`1<<63` = Main, skipped by both scans; inference), `+0x468` disabled-state
byte, `+0x4a0` schema pointer (name at `+0x8`/`+0x10`, deployer 20 bytes
at `+0x70`). RDX = creation argument: short name String `+0x00`, full
name String `+0x18`, collateral `+0x30`, oracle-updater option `+0x38`, mode
flag `+0x4d`, exchange block pointer `+0x58` (asset count `+0x28`,
collateral ring `+0x2e8..+0x300`, name ring of stride `0x68` at
`+0x188..+0x1a0`, name vector of stride `0x38` at `+0x228/+0x230`),
deployer `+0x6c`, exchange byte `+0xb9a` copy at `+0x80`.

Each case hashes every byte of the existing registry before and after the
call: the two vector headers, every row and schema, the exchange block and
its name and collateral stores. `verify.py` fails if any byte changes.

## Evidence

Order of the checks (observed; a case that fails two checks reports the earlier one):

1. `cmpq $0x7cf, 0x10(%r12)` at `0x4469e44`: a clearinghouse count above
   1999 returns `0xf0` "too many perp DEXs". Counts 1, 2, 3, 1998 and 1999
   pass. 2000, 2001, 4096, 2^32, 2^63-1, 2^63 and 2^64-1 fail. At most 2,000
   DEXs exist, Main included.
2. `0x446b170`: a HIP-3 row with the same 20-byte deployer returns `0xf0`
   "can deploy at most one DEX" (0x7d23a5). Rows in state 0, 1 or 2 count.
   Migrated rows (state 3, `cmpb $0x3, 0x468(...)` at `0x446b1ba`) and Main
   rows are skipped. Flipping any one of the 20 deployer bytes passes. The
   zero address takes part. Two migrated DEXs do not block a third. A
   migrated DEX followed by a user-disabled one does block it.
3. Full name over 100 bytes: `0x158`, with the length as payload.
4. Collateral `>=` the asset count: `0xfa`. With the mode flag, exchange byte
   3 gives `0x91`, and nonzero collateral gives `0x101`. A collateral that
   is not listed or is flagged gives `0xf0` "Collateral asset not supported".
5. `0x446ab10` short name: `0xf0` with the length, canonical or lower-case text.
6. Full name outside 1..=50 bytes: `0xf0` "Perp DEX full name can be at most
   50 characters long". This text is also returned for an empty full name.
7. `0x446a8e0` returns `0xf0` "duplicate perp DEX name" for any of four
   matches. `str::contains("spot")` (`0x43cd5b0`; after step 5 names have at
   most 4 bytes, so only `spot` itself matches). A HIP-3 row of the same
   name in any state, migrated included, because the lookup `0x446af70` skips
   only Main. An entry of the `0x68` ring. An entry of the `0x38` vector.
   Names compare by exact length and bytes: `xy`, `xyzw` and `XYZ` do not
   match `xyz`.
8. Clearinghouse count different from the row count: `0xf0` "unexpected".
9. Otherwise the call to `0x447edf0` is reached with the new PDI equal to
   the clearinghouse count.

Totals: 97 cases, 45 reach row construction and 52 are rejected (11 at the
DEX limit, 9 by the single-DEX scan, 10 by the duplicate-name check). In all
97 cases the existing registry is byte-identical after the call. On every
rejection both argument strings with nonzero capacity are freed.

## Implementation and comparison

No crate change was needed. `src/dex-registry/tests/dex_creation_limits_emulated.rs`
rebuilds each registry with `DexRegistry::register_main`/`register_hip3`, the
collateral list with `collect_ring_collateral`, and runs
`DexRegistry::prepare_registration`. All 97 rows agree: status, message, the
0x158 payload, and for `reached` the PDI, name and deployer. The registry
length is unchanged. The test maps each `RegistryError` to the #115 status
and text; the mapping is part of what the oracle checks.

Target corruption controls (`--self-test`): five code patches, each changing
the named row. Limit immediate `0x7cf -> 0x7d0` at `0x4469e49`: 5 rows.
Migrated tag `3 -> 2` at `0x446b1c2`: 4 rows. Deployer mask
`0xffff -> 0xfffe` at `0x446b21a`: 11 rows. The `spot` `jne` at
`0x446a91f` removed: 1 row. Full-name bias `-51 -> -52` at `0x446a246`:
2 rows. A changed oracle row is also detected.

Rust mutation controls (`mutants.sh`, temporary copies only). Each of five
edits to `registry.rs` fails the replay: limit `>= 2000` to `> 2000`; no
migrated skip in `check_single_dex`; `spot` to `spt`; full name `0..=50`;
count `!=` to `<`.

## Results and limitations

- Behavior: for creating a DEX twice, by deployer and by name, and for the
  DEX limit, #115 and `prepare_registration` agree on all 97 cases. The
  registry is unchanged on every path up to row construction.
- Not covered: whether row construction, the push in `0x2c46270` and the
  asset step leave the other rows unchanged on success; the oracle-updater
  branch; ring or vector layouts that wrap (`head != 0`) or use the
  `1<<63` capacity sentinel; disabled-state bytes above 3; the
  `cap == 1<<63` short-name niche at `0x446a4e9`.
- No byte window, no identity credit, no gate change.
- Next question: run the success path through `0x447edf0` and the commit in
  `0x2c46270`, and check that the only registry change is the appended row.
