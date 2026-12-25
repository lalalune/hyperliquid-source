# RE-009 · #3910 · Storage release dependencies

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The registry input is `9eea34cf5015d8a1707e4c6096dbd29160cc1e22`.
All observations are static. Only independent Rust probes were built.

## Result

All 22 existing Storage / rust-core registrations now have raw matches.
The gain is **435 equal bytes** in the existing extent. Exactly 120 more
four-byte fields are placed. The arithmetic differs because some bytes
of the unplaced fields already equalled the target. The work adds no
new span, changes no ownership and requests no milestone.

| Family | FDEs | Prior raw | Linked raw | Prior fields | Linked fields |
| --- | ---: | ---: | ---: | ---: | ---: |
| Hub inputs, guard and map | 4 | 780 | 830 | 8 | 23 |
| Loaded group and routes | 4 | 495 | 577 | 11 | 33 |
| Writer slot, buffer and registration releases | 8 | 914 | 1,019 | 29 | 57 |
| Three-table releases | 5 | 768 | 950 | 0 | 50 |
| Asset callback row | 1 | 604 | 620 | 17 | 22 |
| **Total** | **22** | **3,561** | **3,996** | **65** | **185** |

[replay.py](replay.py) erases all 22 code extents together before
inference and repeats with 0xcc in place of zero. It retains ELF dynamic
relocations, the PLT, unwind records and the code of disjoint functions.
[inputs.json](inputs.json) identifies the archived compiler sections
and their zero-filled ET_REL fields. It has no predicted destinations.
Every placement uses the compiler body and signed S + A − P with addend
−4. Calls, jumps and RIP-relative slots are decoded again after placement.
The first comparison with any selected instruction bytes follows both
predictions and the corrupt-input controls.

[comparison.json](comparison.json) preserves the raw references, per-field
resolutions, disjoint sites and controls. [prior.json](prior.json) records
the historical source hash and filled offsets of each old candidate. After
prediction the verifier reconstructs all 22 of those exact old slices from
the already predicted fields. Each replacement retains its full previous
registration. All 3,996 single-byte flips, 185 address increments and ten
plausible alternative helper assignments fail the raw comparison. Changing
a writer child, route tree, directory Arc slot or single-table call in a
disjoint witness also breaks prediction before comparison.

## Evidence for the placements

### 1. Writer and local releases

A clean build of the [slot probe](../RE-001-node115-rust-core-p06-route-writer-option-drop/README.md)
produces the 370-byte writer and both local children in one object.
[writer.py](writer.py) checks their linked symbols, full STT_FUNCs and
CFI, and verifies that the 103-byte buffer and 79-byte registration child
use the expected local definitions. The buffer and slot reach the same
BufWriter specialization. The CIE back-reference is verified and reset
before linking. The fresh three bodies also equal the previous independent
[route release](../RE-009-node115-route-writer-release/README.md)
and slot compiler records.

The unique complete slot CFI and exception profile occurs at `0x3d09a90`.
The profile search also finds 29 buffer drops and 31 registration drops.
Each of the 25 and 28 surviving bodies, respectively, agrees after linking
the corresponding probe. For the 19 disjoint 360/369-byte writers with
the shared initial file call, each actual pair of direct cleanup calls
equals the nearest two profile matches in **both** code and FDE order.
The slot has the same prologue and suffix as the 360-byte writer at
`0x38f9130` with a ten-byte sign test inserted. The same pair rule
puts its local releases at `0x3cef1c0` and `0x3d0ef60`. The disjoint
buffers on either side, `0x36ceb70` and `0x452c3b0`, and the writer
at `0x38f9130` all reach `0x41d42a0`. The 25 surviving buffer
specializations form nondecreasing runs of direct BufWriter destinations.

The other buffers use the enclosing writer's own file release, including
`0x4763890` → `0x4779700` for the copy at `0x4763620`. That destination
differs from the RPC writer's `0x582c410`. The new compiler witness fixes
the linkage of the wrapper and its cleanup children. It leaves the
earlier 442/482-byte nested BufWriter discrepancy open.

### 2. Loaded tables and native hub

The [three-table loader](../RE-009-node115-loaded-evm-tables/README.md)
at `0x38c2690` supplies selector, router and constructor order. Each
router's landing pad at field +0x40e supplies a different tree release,
with entry widths 36, 48 and 72. The loader separately calls the first
two loaded wrappers on partial construction. Holding the first one's
common operands fixed and varying only the two tree sites selects exactly
one complete 153-byte function per width. These are the children of
`0x38f85e0`, in order. A separate aggregate at `0x51c3190` verifies the
order, unwind repeats and hub slot. Three constructor landing pads and
`0x3d0c700` identify the three 139-byte route drops. Each has the same
local release pair as the unique slot above.

The [hub constructor](../RE-009-node115-evm-hub-release/README.md)
at `0x38b3ad0` passes its input in RBX to `0x38fe5f0`. It moves the map
at RSP+8 to RSP+0x48 following two counts and the string. Cleanup of
that temporary at RSP+0x20 uses `0x38ea850`. Before the move the map
is released via `0x38eee10`. The native hub slow path passes the map at
+0x28 to `0x392e540`. Two disjoint map bodies share the same iterator
`0x3907b70`, and identify different Arc/guard pairs. The database slow
release `0x1697b60` itself releases the directory via slot `0x64e2100`
to `0x1697d00`. The replay tests the guard relationship on every
available disjoint variant before linking the missing directory guard.

### 3. Table and callback copies

The [Table compiler record](../RE-009-i3910-shard-placement/compiler.json)
links exactly at eight 50-byte FDEs. All 36 disjoint direct sites select
the single-table copy assigned to their local buffer and registration
pair in code order. The five [triples](../RE-008-node115-three-table-drop/README.md)
each have one such candidate. All 78 external calls or jumps to them
agree in code order. At `0x5a8d150` the caller also invokes the predicted
single-table cleanup twice. Only the private leaf for `0x2ddf700` loses
all direct references during withholding.

The [archive writer release](../RE-009-i3910-archive-row-release/README.md)
is the sole other 620-byte compiler match. Four local helper classes
cover the block, receipts, system transactions and input map. The
block class uses a 392-byte linked prefix ending before the local tail
call. The other classes use complete linked functions. Exactly one
candidate in each class has no remaining E8/E9 sites in the indexed
functions and no dynamic relocation referring to it. These four also
share the callback owner's buffer and registration pair in code and
FDE order. At the block tail, the callback inlines the last 48-byte
vector deallocation where the writer calls a 34-byte helper. Both
use equivalent 208-byte cleanup functions for the preceding field.

## Limits and counterexamples

Proximity is empirical evidence for these local copies. The frame
ordering of 39 later caller sites disagrees with the triple's frame
neighborhood even though all 78 code positions agree. The leaf itself
uses a different CIE. Across 91 disjoint archive-helper sites, six in
`0x4bf7ee0` reach a more distant block helper. The replay retains these
exceptions and requires the independent incoming-edge test for all four
callback choices. Absence of direct calls cannot rule out indirect uses.
Original Rust names, exact payload types, runtime branch selection,
transitive helper equivalence and whole-node identity remain open.

## Reproduction

Change types: non-ui

Run at repository root. The first command replays the pinned compiler
outputs. The remaining commands also rebuild the writer family on
Linux x86-64 with Rust 1.95.0 and the repository's offline dependencies.
Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33 were used.

```sh
p=research/work-items/RE-009-i3910-route-drops
python3 -B "$p/replay.py"
b=$(mktemp -d)
h=research/work-items/RE-001-node115-rust-core-p06-route-writer-option-drop
CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true bash "$h/build.sh" "$b/target"
python3 -B "$p/writer.py" "$b/target/release/deps" > "$b/writer.json"
cmp "$p/writer.json" "$b/writer.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Build log](build.log) substitutes `$ROOT` for the scratch path.
[Offline log](offline.log) includes the fresh extraction and full replay.
