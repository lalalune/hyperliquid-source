# RE-001 #3914 · Extra-agent expiry and removed-address collection

Component `l1-shared`, worker `l1-shared-low`. Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base commit `ea35af179f`. The complete FDE at `0x3da7d60..0x3da8138`
contains 984 bytes. Its start is below the worker boundary `0x44db400`.
This closes the partial closure comparison in
[agent-prune-retain](../RE-010-node115-agent-prune-retain/README.md).
No acceptance gate changes. No captured executable runs.

## Observations

The checked call chain is maintenance at `0x3be8064` to `0x3ed3100`,
its retain call at `0x3ed3120` to `0x3d97260`, and the two closure calls
at `0x3d97296` and `0x3d9732b`. The closure queries the owner at bucket
+32. An absent owner selects collection of every agent address and returns
false. A present owner scans 56-byte agents with String storage at +0,
an optional 12-byte timestamp at +24, and the 20-byte address at +36.
A zero date word survives. A timestamp strictly before the clock is
removed; equality survives. Date comparisons are signed, time fields unsigned.

The first scan finds a hole, and the second compacts later survivors while
freeing removed names. Both the absent-owner and expiry paths collect
addresses into a vector and fold them into the removal set. The caller
drops the owner bucket when the closure returns false. The closure returns
false for a present owner whose vector is empty after pruning. The branch
at `+551` tests the vector capacity niche before extending the set.

## Independent Rust and source-shape inference

`probe/src/main.rs` uses vendored IndexMap 2.7.1, chrono 0.4.38 and
**tikv-jemallocator 0.6.0**, with an MIT Rust implementation of the observed
predicate and collection. The library supplies the address type and two
Vec push users, preserving the existing cross-crate allocation boundary.
There are no allocator stand-ins, assembly bodies or target-derived operands.
All dependencies are local paths after the manifest patches; the lockfile has
no registry sources.

The reconstructed expiry method returns `(bool, Option<Vec<Address>>)`,
always with Some. A nested predicate takes `&Agent` and the clock **by value**.
It is naturally inlined without an inline attribute. This reproduces the
clock load before the owner query, the seconds/fractions hoist in the first
scan, and the loads inside the second scan. The direct predicate produced
979 bytes. A helper taking the clock by reference produced 984 bytes but
181 non-relocation byte differences. The by-value helper produces 984
bytes with zero such differences. Raw diagnostics are in `source-shape.log`;
those exploratory layouts receive no registration credit.

Type and method names, source grouping and the tuple spelling are inferences;
the original source text is unknown. The successful compiler profile is
Rust 1.95.0 (`59807616e 2026-04-14`), edition 2021, opt-level 3, ThinLTO,
overflow checks and 16 binary codegen units. `--emit-relocs` retains linker
records without patching bytes. Two separate builds with initially empty
CARGO_HOME and target directories produce identical linked `.text`,
extracted bodies and comparison records.

## Byte and relocation checks

All **936/936 non-relocation bytes** match. The 12 excluded fields are only
four-byte displacements with addend -4 in the compiled ELF's `.rela.text`.
The stripped target has no corresponding static relocation table: its call
opcodes, relative destinations, GOT relocation kinds and dynamic symbols
are checked. Both raw bodies and all differences are retained in `records.json`.

| Offsets | Kind | Checked destinations |
| --- | --- | --- |
| 36 | PLT32 | IndexMap owner lookup, `0x4716520`; same call in the link and primary passes, matching 38-byte prefix |
| 211, 444 | GOTPCREL | RawVec address grower, RELATIVE at `0x64e9588` to `0x43bc600`; alignment 1, element size 20, minimum capacity 4 |
| 265, 505, 972 | GOTPCREL | `_rjem_sdallocx`; RELATIVE at `0x64df4a0` to `0x635de30`, allocator size/flags entry contract |
| 607, 888 | GOTPCREL | RawVec error dispatch; RELATIVE at `0x64df498` to `0x141e264`; both downstream capacity/allocation error destinations checked |
| 658 | GOTPCREL | `_rjem_malloc`; RELATIVE at `0x64df480` to `0x6355830`, small allocation and TLS entry contract |
| 856 | PLT32 | address IntoIter fold, `0x3d3a760`; 459-byte helper matches outside its own relocation fields |
| 929 | GOTPCREL | `memmove`, GLOB_DAT at `0x64df568`, undefined dynamic symbol checked on both sides |
| 980 | PLT32 | `_Unwind_Resume`, PLT jump to JUMP_SLOT on both sides |

Repeated references must resolve to the same compiled destination; distinct
target destinations must remain distinct. No masked twin is registered.
Only this first-party closure is credited. The outer standard-library retain
body is already registered as a dependency and is not counted again.

Helper body identity is **not** claimed: owner lookup is 419 compiled bytes
versus 421 target bytes; the grower is 48 versus 100; malloc is 178 versus
194; sdallocx is 152 versus 165. The diagnostic records preserve both bodies.
Transitive relocations, unwind/exception data, whole-component data and
complete FDE ownership remain open. The next questions are the maintenance
parent at `0x3be7fc0` and pending cleanup parent at `0x3be8660`.

## Offline reproduction and controls

From the repository root:

```sh
p=research/work-items/RE-001-node115-l1shared-low-extra-prune
python3 -B "$p/verify.py"
python3 -B -m unittest discover -s tests -p test_l1shared_low_extra_prune_115.py -v
# Use an initially empty CARGO_HOME and a separate CARGO_TARGET_DIR:
cargo +1.95.0 test --offline --locked --manifest-path "$p/probe/Cargo.toml"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The comparator rejects 1,980 mutations: one bit in every byte on either side,
including displacement fields, plus each relocation kind. Five Python tests
also reject changed callees paired with changed records, a substituted GOT
endpoint, wrong imports, malformed PLT jumps, symbols, widths and addends.
Four Rust tests cover all 64 owner subsets of six rows, stable ordering,
missing expiry, empty owners, duplicate removed addresses, retained names,
one-nanosecond equality boundaries, negative dates, second/day boundaries,
vector growth and multi-node removal sets. Only reconstructed test code runs.
See `offline.log` for the actual two-build and targeted test outputs.
