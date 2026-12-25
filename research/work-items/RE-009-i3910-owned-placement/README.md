# RE-009 · Owned database directories and the shared release path

Storage #3910, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are virtual. The question is where the compiler references in eight
owned-directory functions lead, including the cleanup edge that the
[storage inventory](../RE-009-i3910-storage-function-inventory/typed-callees.tsv)
lists at `0x1696780`. The constructor's failure path reaches a **231-byte
Rust core destructor**. Both that destructor and the ordinary Arc release
reach **Foundation's process-wide registration release** at `0x1570bf0`.

## Evidence

Change types: non-ui

Test results: Two clean offline builds of the nine storage-side probes and
two clean offline builds of the three registration probes on Linux x86-64
Boat 03, using input revision `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
The static replay below passed normally and under Python optimization.
A [second replay](main.log) against the witness files and comparator at
`6f1628e49f4ed8b7069be7ae845d3c427ec3b7e0` also passed. The full registry
at that revision, including inline records, had the eight prior Storage
windows and three Foundation-side windows. It had no window for `0x1696780`.

Proof of change: [Compiler RELAs](objects.json), [registration RELAs](registry.json),
[placed instruction disassembly](disassembly.tsv) and [comparison](records.json)
give a complete immediate binding for each of the 395 fields. The eight
existing Storage windows improve from 8,292 to 9,144 equal bytes, resolving
249 previously masked fields. The 231-byte destructor is the only new
window. The additional 808 bytes check the shared dependency under its
original owners. No component gate or percentage is requested.

Runtime logs: [Storage builds D](build-d.log) and [E](build-e.log),
[registration builds A](build-ra.log) and [B](build-rb.log), and
[static replay](offline.log) record actual offline runs. The build logs
replace build-host directory prefixes with `$BUILD`, `$ROOT` and
`$CARGO_HOME` where applicable and strip trailing whitespace. The target
ELF and the linked probe executables were never run.

### Complete code windows

The raw column uses the first compiler extraction with its original fields.
Prior uses the existing registry source, including previous placements.
Placed gives the number of identical bytes with no masks. Fields count
four-byte relocations, and pending counts those still open in the prior source.

| Start | Owner and operation | Raw | Prior | Placed / size | Fields | Prior pending |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `0x16961b0` | Storage directory constructor | 1,280 | 1,304 | 1,401 / 1,401 | 35 | 29 |
| `0x38b3830` | Storage EVM preflight | 522 | 566 | 657 / 657 | 34 | 23 |
| `0x38b3ad0` | Storage EVM hub | 1,024 | 1,116 | 1,212 / 1,212 | 49 | 26 |
| `0x4524660` | Storage EVM open | 972 | 1,068 | 1,147 / 1,147 | 45 | 21 |
| `0x4e33ef0` | Storage core hub | 778 | 850 | 949 / 949 | 44 | 26 |
| `0x57c42d0` | Storage EVM owners | 279 | 279 | 322 / 322 | 13 | 13 |
| `0x57c4420` | Storage core owners | 444 | 442 | 508 / 508 | 21 | 21 |
| `0x57c6530` | Storage core open | 2,667 | 2,667 | 2,948 / 2,948 | 90 | 90 |
| `0x1696780` | Rust core, ArcInner cleanup for Storage | 175 | — | 231 / 231 | 14 | — |
| `0x1560e30` | Foundation strict registration | 346 | 382 | 442 / 442 | 25 | 16 |
| `0x1570bf0` | Foundation token release | 252 | 280 | 347 / 347 | 24 | 17 |
| `0x1569a40` | Rust core, Foundation mutex guard | 15 | 15 | 19 / 19 | 1 | 1 |

All 12 compiler functions have the observed FDE length. The complete
[placed stream](placed.bin) contains 10,183 bytes, of which 8,754 were
already equal in the raw extractions. Offsets and hashes are in the
comparison. The three later rows for the Foundation path retain separate
ownership. No unresolved code offsets remain in these 12 windows.

### What gets released

* The directory map builders at `0x5b722c0` and `0x5b80150` both use
  `0x64e20c0` to reach `0x16961b0`. The latter's `call` at `0x1696370`
  uses `0x64e11e0`. An independent caller at `0x38c6590` supplies the
  same slot. Its ELF RELATIVE addend names `0x1560e30`.
* The constructor's allocation-failure call falls in the LSDA interval
  `[+1331,+1347)`, which lands at `+1349`. The cleanup calls
  `0x1696780` from `0x16966fd`. The new function occupies
  `[0x1696780,0x1696867)` between the adjacent registration and SIMD
  helpers. Its CIE, FDE and LSDA start at `0x103d604`, `0x1069e88` and
  `0x18cfc4`.
* The ArcInner destructor checks the build-mode Once state at
  `0x64f01c0 + 24`. It releases the directory string at object offset
  `0x10`, passes the embedded registration at `0x28` to the call at
  `0x16967b2` and releases its owned name. That call uses `0x64e10a0`,
  independently observed in `0x1696730`, `0x1697a60` and the ordinary
  directory Arc slow path at `0x1697d00`. The slot resolves to
  `0x1570bf0`. An exception at the release call lands at `+200`, freeing
  the name before resuming. Once failure lands at `+156`, which cleans
  both fields. A second failure in the latter registration cleanup
  goes to `+194`.
* The disjoint [retry implementation](../RE-001-node115-foundation-registration-retry/README.md)
  at `0x1560ab0` supplies the 32-byte zero-initialized cell at
  `0x64ffe60` and the tree at `0x64ffe68`. Its two insertions use
  `0x153a130`. The [Foundation probe](../RE-001-node115-foundation-registration/main.rs)
  rebuilds strict insertion and removal with the same compiler static
  and addends of −4 and +4. Release rebuilds the key with the literal
  double-colon separator and removes it through `0x153aa70`. The panic
  Locations resolve to `base/src/singleton_set.rs` at lines 12 and 46,
  column 13. The lock and unlock slots lead to `0x5bb59d0` and
  `0x5bb5650`. The guard at `0x1569a40` uses the same unlock slot.
* The EVM and core opens use `0x64e2100` for the directory Arc at
  offsets 975 and 1,129, and 2,706 and 2,930 respectively. Cache releases
  use `0x64e2120` and reach `0x5c414a0`, whose operand at `+10`
  references `rocksdb_cache_destroy`. The two opens call `open_cf` at
  `0x3d5ed10` and `open_raw` at `0x5828940` respectively. The remaining
  option constructors, cache, block size, table factory, write buffer,
  ownership transfer and error cleanup references are listed per
  instruction in the TSV.

## Implementation and comparison

[build.sh](build.sh) uses the existing independent Rust probes in
`RE-009-node115-*`, the separate
[core-open experiment](../RE-009-i3910-owned-open/build.sh),
[EVM owners](../RE-009-i3910-evm-hub-owners/README.md) and
[core owners](../RE-015-node115-db-hub-dir/README.md). The original local
`BUILD_MODE` probe emits a 219-byte ArcInner destructor and fails the
extent check. Its digest is retained in each build log. In a private
copy, moving the initialization beside the registry and using two
codegen units produces the 231-byte body. This only establishes a
sufficient compilation context. The caller and alternate destructor
come from distinct compiler experiments. The supplemental
[registration experiment](registration.sh) builds the independent
`node115-base/src/registration/token.rs` implementation with its own
parking_lot lockfile and ThinLTO.

[compiler.py](compiler.py) reads STT_FUNC bodies, RELAs, CIEs, FDEs and
exception tables without a target argument. Seven of the nine Storage-side
bodies and all three registration bodies are post-ThinLTO objects. The
two directory map callers come from linked probes with `--emit-relocs`.
[Both](objects.json) [builds](objects-b.json) agree on all code bytes.
Some Rust symbol hashes and the core hub object-relative CIE distance
differ. Both registry extractions are byte-identical. Old registry
sources are supplied through [prior.json](prior.json) for comparison
only after constructing the new candidates.

1. [locate.py](locate.py) authenticates the ELF and reads real CIE/FDE
   records. It redacts the nine storage-side bodies plus both registry
   functions before placing code. The guard is located by a unique
   15-byte fixed prefix, excluding its final operand, then redacted too.
   The disjoint reader rejects all 12 ranges. The comparison stage
   alone uses their complete target text.
2. [Helper](witnesses.json) and [registration](registration-witnesses.json)
   templates specify previous compiler bodies and their explicit field
   exclusions. Searches compare only fixed spans at complete, equal-length
   FDEs. For the disjoint parking_lot helper the paired TLSGD relaxation
   also requires the GD and LE instruction sequences. Helper exclusions
   never apply to a measured body. The map templates distinguish their
   first collector calls. The error and writer methods, dynamic slots,
   panic data and duplicated monomorphizations have separate bindings.
3. [roles.py](roles.py), [items.py](items.py) and
   [registration.py](registration.py) associate producer fields with
   independently located items. The replay checks 42 literal references,
   14 vtable layouts and pointer offsets, six sysroot Location layouts
   and nine independently translated panic sites. Sixty further data
   references expose only an object symbol or linked section item.
   For these, location checks use disjoint operands, typed tables,
   literal pools, shared state or section membership as recorded.
   The 75 disjoint operands retain original bytes and disassembly.
4. For PC32, PLT32 and GOTPCREL, the placed signed word equals the
   resolved base plus addend minus the field VA. Linked section RELAs
   fold an item offset into the addend. Their original values stay in the
   record, and the chosen item's address is relative to the next PC.
   Other addends are preserved, including the checkpoint suffix, build
   state at +24, null-handle text at +14 and tree at +8. Capstone verifies
   both the whole-function field census and the resulting destinations.
5. [unwind.py](unwind.py) packs each FDE between neighboring disjoint
   frames, uses the shared Rust CIE and checks the indirect personality
   pointer against the matched sysroot implementation. It places exception
   tables from adjacent LSDA bounds. The core open uses the preceding
   table's type base and terminal zero word. The linked EVM owners FDE
   loses four trailing DW_CFA_nop alignment bytes and gets its corresponding
   length. All other CFI instructions survive unchanged. All 828 placed
   FDE bytes and 807 unmodified LSDA bytes match. The CIE checks reuse
   shared records. No additional code credit is assigned to unwind data.

## Reproduce

Run from the repository root with the digest-pinned ELF, Python 3.11 or
newer, Capstone 5.0.7 and pyelftools 0.33. The default replay reads the
preserved producers and compares all generated files. Only an explicit
`--write` regenerates the three comparison outputs in this packet.

```bash
set -eu
p=research/work-items/RE-009-i3910-owned-placement
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
python3 -O -B "$p/verify.py"
```

For fresh compiler inputs use a Linux x86-64 checkout of the input revision
above with this packet available at `$p`, Rust and Cargo 1.95.0, LLVM
22.1.2, GCC 13.3, libclang 18, GNU binutils 2.42 and cached registry
dependencies. The build uses offline mode, one Cargo job per probe and
unused output paths. Six unavailable registry archives use the same
versions under `src/node115-db/vendor` in scratch manifests. The script
checks the graph difference caused by the vendored jobserver's missing
Windows-only getrandom dependency. The RocksDB probes link against an
empty archive with unresolved native references ignored. Only their
Rust object sections enter comparison.

```bash
set -eu
p=research/work-items/RE-009-i3910-owned-placement
for run in a b; do
    bash "$p/build.sh" "work/owned-probe-$run"
    bash "$p/registration.sh" "work/registry-probe-$run"
    python3 -B "$p/verify.py" --objects "work/owned-probe-$run/objects.json" \
        --registry "work/registry-probe-$run/registry.json"
done
```

## Results and limitations

The replay rejects single low-bit corruptions at each byte of every body,
CIE, FDE and LSDA and rejects end truncations. It separately rejects a
missing release landing pad, swapped acquisition, release, lock or cache
slots, shifted data items, removed RELAs and corrupt compiler literals,
trait layouts and Once metadata. Eight call-to-landing-pad transitions
are verified against the emitted Rust call-site tables.

The ELF observations are specific to this digest. Source names, Rust
types, CGU associations and duplicate selection are inferences. In
particular, insertion and SIMD helpers have three and eleven matching
templates respectively. Proximity selects them, with a second check
against the paired sort and against the destructor's alignment. Repeated
Location and string pools use the explicitly recorded nearest-item rules.
These choices reproduce the measured fields. They do not prove the
original link order. Source paths and line numbers of independently
authored panic sites can differ from the target. No transitive helper
closure, complete data-section reconstruction, executable link, runtime
behavior or whole-Storage equivalence is claimed. The remaining question
is whether a single integrated build can emit the constructor, its
destructor and the shared registration pair together with these placements.
