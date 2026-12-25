# RE-006 #3915 · Indexed and serial crossed-book checks on node #115

Component `orderbook`, Linux x86-64, ELF virtual addresses with exclusive ends.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Static analysis
and execution of independently built Rust only. This packet requests no gate.
The two panic formatters and two slot callbacks below are complete matched functions. The parent
checks have bounded behavioral evidence. Enabled diagnostics in these
fixtures do not establish that a live exchange would select that mode.

## New code identities

| Parent FDE start | Top orders call site | First formatter LEA | Rust callback FDE | Raw equal | Placed equal |
|---|---|---|---|---:|---:|
| 0x58e74c0 | 0x58e88d1 | 0x58e88e3 | 0x59404e0..0x59406ca | 432/490 | 490/490 |
| 0x58e8970 | 0x58e9d81 | 0x58e9d93 | 0x5941250..0x594143a | 433/490 | 490/490 |

`RE-006-i3915-crossed-book-format` covered the different formatter pair
0x241e4b0 and 0x241f050 reached by the 12,076-byte parents. The new
callbacks inline the normal collection disposal. Their unwind cleanup
functions are 0x594cfe0 and 0x594cfb0. Each normal path tests the active
variant before releasing ring storage via 0x64df4a0 or calling tree
destruction at 0x52448f0. The caller uses 0x43f060 and the Location at
0x64b6540, which resolves to `l1/src/book/book/mod.rs:1153:17`.

`lib.rs` adapts that MIT packet's formatter ABI, field order and scan.
The hybrid map collection uses the MIT
`RE-001-node115-base-l1map-from-iter/probe.rs` semantics with a sorted,
deduplicated VecDeque through 64 items and a BTreeMap above 64.
Collectors 0x4d55040 and 0x4d54360 both test that threshold at +0x145.
The scan starts at +0x88, visits +0x90 slots with stride 0x110, and
uses +0x98 as the occupied count. The `Book` template at 0x44bac0
identifies the halfs, oid_to_key, cloid_tracker, book_orders, asset,
user_states, last_trade_px and total_sz projections. The rebuilt template
is 132 bytes. Callback type tags distinguish projected fields. Field and
slot interiors, their inner Debug implementations and unused formatter
state remain opaque. No identity claim for their output is made here.

The private Orders destructor selects one active variant. Its branch hint,
LLVM branch weight and explicit layout are code generation choices.
Profiles and original compile settings are unknown. The dependency is
`tikv-jemallocator` 0.6.0 with its actual native build. `tests.log` covers
layout, vacant slots, ordering, both sides of 64, a failing writer and
unwinding. With the identical Rust and LLVM's default branch weight,
both candidates also have length 490. They each differ from the successful
build at 31 unplaced byte offsets starting at 403. `negative.json` retains
both rejected objects' records.

`records.json` records two-build raw text, the exact difference offsets,
symbol names, relocation fields, target-derived addresses, CIE, FDE,
exception tables and digests. `verify.py` checks the caller references,
helper FDE starts, destructor branches, GOT relative relocations and
_Unwind_Resume through the named PLT relocation. Per body it validates
nine R_X86_64_PC32, four R_X86_64_PLT32 and three R_X86_64_GOTPCREL
records. It writes only those zero fields using `destination - 4 - fieldVA`
and checks all 490 output bytes. No masks or substitutions. Relocating
these fields relies on target placement. This does not recover a link map.
The Rust-generated 32-byte CIE and 60-byte FDE agree after placing record
references, including the separate personality pointer. The 40-byte
LSDA agrees directly for each body. Shortening either function or
altering any single output byte, any symbol, the template or any of
the three unwind records fails a control. The shard
`research/byte-windows/ob-crossed.json` references `bodies.bin`. No data
or helper credit is claimed through the formatter records.

## Indexed callbacks and the central counterexample

`cross.rs` implements the two optional and one vector probes over an
IndexMap and a separate `lookup.rs` crate. The default builds leave the
VecDeque binary searches out of line and inline the map projections.
`slots.rs` adapts the MIT `RE-006-slot-map-4e37a10` single-u64 hasher
to the Rust 2024 edition. `prod.rs` keeps the two needed specializations
available at link time. Opaque fields preserve only the verified layout.
The order link names and unused state data are unknown. An order's owner
and the copy passed with its links have equal values. Passing both allows
the compiler to load the first directly and to use the copy afterwards.

The actual callback at 0x5943160 is reached by the call at 0x5b5bdba.
The call at 0x5b5bf0a reaches its twin at 0x5943850. Each FDE is 1,772
bytes long and decodes to 405 instructions ending in a return.
`callbacks.py` checks one independently generated symbol against both
VAs. The object agrees at 1,721 raw positions per copy. Each rebuild
has 14 relocations, nine PLT32 calls, four GOTPCREL references and one
PC32 Location. Only the linker fields are placed, with the same S+A-P
rule as above. Both full bodies agree, and each 24-byte CIE and
76-byte FDE agrees after placement. Neither FDE has an LSDA. Each
byte mutation, wrong symbol, short body, changed Location, CIE or FDE
is rejected. `callbacks.json` records the source text, fields, helper
comparisons and both targets. `callbacks.bin` contains the two placed
results. The four registered functions total 4,307/4,524 equal raw bytes
and 4,524/4,524 after placement. This counts physical extents and reuses
one Rust slot callback for two VAs.

The bounds check uses the compiler's remapped
`z_vendor/indexmap/src/map.rs:762:26` at Location 0x649e918.
The entire path and record agree with the node, including the
R_X86_64_RELATIVE path pointer to 0x449ca9. The GOT resolves
`memcmp` through 0x64dfb50 and the bounds panic through 0x64df620.
The linked application is a probe. Its other helper bodies are compared
unplaced and separately in `callbacks.json`. This build emits 319 bytes
for the global position lookup (target 319), 455 for owner lookup
(target 455) and 310 for the inner search (target 308). The new result
connects the binary search helpers to these book calls. It does not
claim independent identity of those three helpers through this build.

With 16 codegen units and LLVM tail duplication during placement
disabled, the same source produces a 2,012-byte callback. The targets
0x24261d0 and 0x24269b0 have that length, but only 857 raw bytes
agree in each. The first difference at +0xd is the stack adjustment,
0x68 vs 0x78. It precedes every relocation. `central.json` and
`central.log` preserve this failed candidate. The alternate build
does not contribute a window.

## Whole diagnostic and index dispatch

`graph.py` validates FDE extents, all decoded local branch destinations
and pairwise relative branch sites. `edges.json` records FDE and CIE
references, hashes, direct calls, RIP references and LSDA call-site
ranges. A conservative walk takes both conditional successors, permits
return from calls, and seeds cleanup landing pads from the LSDA. It
accounts for every non-NOP instruction in the 12 extents. This is a
structural check. Feasibility of every path and every indirect callee
is outside this comparison.

| Parent | Length | Indexed driver | Callback | Callback size | Level check |
|---|---:|---|---|---:|---|
| 0x58e74c0 | 5288 | 0x5b5bde0 | 0x5943850 | 1772 | 0x518f240 |
| 0x58e8970 | 5288 | 0x5b5bc90 | 0x5943160 | 1772 | 0x518f240 |
| 0x23d4790 | 12076 | 0x29f9b70 | 0x24261d0 | 2012 | inline |
| 0x23d76c0 | 12076 | 0x29fa7c0 | 0x24269b0 | 2012 | inline |

`RE-006-node115-i3915-a` checked 22 fixtures for the first two parents
with both dispatchers stubbed. `replay_cases.py` extends the MIT probe
approach, using the static interpreter from `tools/x86_115.py` and
`RE-006-node115-whole-match-call/replay.py`. It keeps the four real
dispatchers, the four slot closures and the level checker in the
instruction stream. The interpreter constructs plain resting books with
the existing placement path, then applies synthetic edits. `check.rs`
independently constructs the corresponding logical levels and indices,
including FIFO links. Both receive the same fixture operations. The
model uses byte-repeated owner IDs, integer slots, sorted map iteration
and a linear global membership test. It tests a trace projection.
The code does not model the exchange lifecycle or reproduce runtime
scheduling.

* Mode zero bypasses the diagnostic. The active form stops on nonzero
  best bid and ask with bid at least ask, before visiting the index.
* The index driver visits 24-byte entries in insertion order. The slot
  at +0x10 of each entry selects a 0x110-byte row. Out-of-bounds indices
  and rows beginning with low dword 2 are skipped. The key is observable
  at callback entry. Remapping a slot demonstrates that the referenced
  row supplies the owner bytes (+0xf8) and the links.
* Both slot callbacks visit optional IDs at +0x40 then +0x30 followed
  by the Vec at +0x50. On a global miss they seek the owner in the
  map at Book+0xe8. If present, they consult that owner's map at
  State+0x20. The serial walk of these state entries uses +0x20,
  +0x10 and +0x30 relative to the value, shifted by eight when the
  first dword equals 2. Names such as trigger describe the inferred
  role of these rows. The lookup result has no verified consumer.
* A full live-slab size pass precedes separate per-level FIFO sums.
  A carry calls 0x64e4ea8 and saturates to u64::MAX if that helper
  returns. The interpreter models the notification boundary as returning
  after validating its arguments, preserving the machine's caller-saved
  clobber rules. It stops at the diagnostic panic boundaries. Signed
  negative slot prices are caught during either the FIFO walk or the
  later cached-cursor walk. A severed next pointer and a separately
  advanced cursor distinguish these paths.
* At 0x58e86db and 0x58e887e and the twin's corresponding calls,
  0x518f240 receives the level in RDI, asset value in RSI, side in RDX,
  signed price key in RCX and Book+0x80 in R8. The probe checks those
  arguments against the observed levels, including both sides and
  multiple prices. The large parents make their cached walk inline.

The synthetic worker points via fs-0x488 and +0x110 to a registry.
At +0x208 it supplies one for zero or one indexed entry and zero for
multi-entry tests to force the unsplit branch. The latter is a branch
fixture, with no assumption that this registry occurs under real Rayon.
The state fixtures include wrapped rings and deliberately small,
height-zero B-tree roots, also synthetic. Other external calls retain the
whole-match harness's memory and host-boundary handling. No live node,
captured state or external chain actions were used.

`traces.log` retains 40 distinct cases across all four parents.
160 invocations agree with the Rust model. Positive runs visit 148
dispatch entries, 400 slot closures, 112 entries to 0x518f240 and 456
inner ring searches checked by state address and ID. All 36 link
observation PCs are exercised. The harness checks the existing book
allocation range after every invocation and separately rejects and
restores 24 condition-code changes in private interpreter input.
An exploratory forced crossing on a one-sided book reached an
unmodelled indirect call at 0x5c8198d. The recorded crossing control
uses a nonempty bid and ask. No assertion about that unsupported
one-sided diagnostic path follows from this comparison.

## Reproduction

From the repository root on Linux x86-64 with the authenticated target
at `artifacts/node/115/hl-node`. The builds used rustc 1.95.0
(59807616e, LLVM 22.1.2), cargo 1.95.0 (f2d3ce0bd), GNU Binutils 2.42,
glibc 2.39, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.32.
Use an offline Cargo cache containing the locked allocator dependencies.
The vendored IndexMap 2.10.0, hashbrown 0.15.2 and equivalent 1.0.3
source paths and compiler remappings are explicit in `closure.sh`.
No root Cargo graph is inferred. The scripts use separate target
directories, optimization, checked overflow, PIE and ThinLTO.
`build.sh` uses 16 codegen units, LLVM likely branch weight 3 and
the Cargo lockfile. `closure.sh` uses one codegen unit for the matching
callback, plus LLVM cold callsite relative frequency 0.

```bash
set -eu
p=research/work-items/RE-006-i3915-crossed
d=$(mktemp -d)
bash "$p/build.sh" "$d/proof1"
bash "$p/build.sh" "$d/proof2"
mkdir "$d/control"
ln -s "$d/proof1/deps" "$d/control/deps"
bash "$p/build.sh" "$d/control" baseline
CARGO_TARGET_DIR="$d/proof2/deps" cargo +1.95.0 test -q --release \
    --offline --locked --manifest-path "$p/Cargo.toml" --lib
bash "$p/closure.sh" "$d/cb1"
bash "$p/closure.sh" "$d/cb2"
python3 -B "$p/verify.py" --builds "$d/proof1" "$d/proof2" \
    --baseline "$d/control" --callbacks "$d/cb1" "$d/cb2" > "$d/offline.log"
cmp "$d/offline.log" "$p/offline.log"
bash "$p/closure.sh" "$d/central" central
python3 -B "$p/central.py" --build "$d/central" > "$d/central.log"
cmp "$d/central.log" "$p/central.log"
python3 -B "$p/graph.py" > "$d/graph.log"
cmp "$d/graph.log" "$p/graph.log"
rustc +1.95.0 --edition=2024 -O -Coverflow-checks=yes "$p/check.rs" -o "$d/check"
python3 -B "$p/replay_cases.py" "$d/check" > "$d/traces.log"
cmp "$d/traces.log" "$p/traces.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For static rechecking of the saved records run `python3 -B "$p/verify.py"`,
`python3 -B "$p/central.py"` and `python3 -B "$p/graph.py"`. The build
commands compare the records against fresh objects. The checks require
normal Python assertions. Outputs above are the offline logs, with
`tests.log` retaining the Cargo test result.

## Remaining scope

The four parent algorithms, the two central slot callbacks, worker
splitting and scheduling, real diagnostic and unwind side effects,
priority structures and the transitive closure of allocator, formatter
and lookup helpers remain outside this identity result. There is no
whole-ELF or full book equivalence claim. The next question is which
IndexMap inlining and owner address lifetimes produce the 0x78 stack
frame while retaining the inline short-map dispatch in the 2,012-byte
callbacks.
