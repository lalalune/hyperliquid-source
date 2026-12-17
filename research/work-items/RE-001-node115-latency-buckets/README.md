# RE-001 #3929 | Latency buckets and shared-source calls in eight inventories

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only. All code ranges use ELF virtual addresses with exclusive ends.
The registry snapshot is `42d8fe824841342826eeb21b03cbd50ac9a2ea2e`.
The local additions come from the [clocked writers](../RE-001-node115-clocked-writers/)
and [consensus error fields](../RE-001-node115-consensus-error-fields/).
No gate or additional registered window requested.

## Evidence

The foundation frame 0x14c3370 calls 0x1548f40 at 0x14c33c1.
The latter's 883-byte FDE has two calls to one previously unallocated
destination. At 0x15491ed the field is at +48 and the key is
`bucket_n` (0x459680, eight bytes). At 0x1549217 the field is at +64
and the key is `bucket_n_orig` (0x466e1d, thirteen bytes). The only
observed parent of 0x159bf00 is this serializer. There is no direct
.data.rel.ro pointer to the helper. The field interpretation follows
[RE-008](../RE-008-abci-step-observer-writer-115/) and the metrics probe.

0x159bf00..0x159c0e3 tests for tag 1, loads the word at +8 and calls
0x1599300 at 0x159bfb6, with `null` on the other path. The rebuilt
serde_core SerializeMap entry over serde_json has 445/483 raw bytes
equal, 443/443 fixed, ten relocations. The decimal writer at
0x1599300..0x15994b2 has 398/434 raw bytes equal and 398/398 fixed.
It uses three references to the same 00 through 99 table at 0x468b6a
and two panic Locations at 0x63ffe80 (itoa line 224 column 1).
This supports a shared generic Option<u64> writer. No new foundation
function is counted. The decimal writer already has a dependency window.

## Implementation and comparison

[latency.rs](latency.rs) adds a derived record to the prior locked probe.
[buckets.py](buckets.py) follows the actual section symbols selected by
the parent. It requires each call to a given direct target to select
one symbol. The field order, key lengths in the instructions and literal
bytes are checked across all 16 keys, including `is_subsampled` via
0x1554100. Two builds produced identical [comparison records](comparison.json).
Across 13 complete FDEs 4,975/5,456 raw bytes and all 4,944 fixed bytes
agree. The 128 four-byte fields are PC32, PLT32 or GOTPCREL with
addend -4. The check includes target destinations, GOT relative addends,
memcpy GLOB_DAT, panic source suffixes and coordinates, escape and
digit tables, fixed CFI and LSDA where present. Source paths differ.
Slot bindings use observed addresses and symbol roles. They do not
establish independent link placement, allocator identity or imported
function code. The prior comparison at 0x1598e80 remains separate.
Our time formatter is 306 bytes against 323, preserved in full.

Every aligned comparison rejects truncation, extension and one bit
flipped at each byte, including displacement bytes. Changing both bucket
types to Option<i64> leaves the parent's unrelocated code **identical**.
Its writer symbol changes and has 939 bytes. The other 483-byte
target at 0x2ec8740 agrees outside the mask but nine destinations differ.
Both controls preclude propagating the comparison on shape alone.

## Proposed review sets

[reconcile.py](reconcile.py) retains the earlier 9,816 disjoint candidates,
applies exact full-FDE catalogue allocations once and updates 0x5a72eb0
to an extent mismatch. 0x595aff0 moves from a foundation candidate to
its ABCI registry owner. The separately reviewed codec and constants
scopes remain fixed, including the exclusion of 0x268fe60 from the
44 constants members. The ABCI suffix at 0x141b1ff remains outside full
FDEs. Registry status is inherited, including any limitations on placement.
The placed column isolates the two prior supplemental placements.
These are candidate counts for review. A final denominator for the
open scopes cannot be inferred from this scan.

| Component | Members | Raw | Reloc | Placed | Unequal extent | Uncompared | Unallocated destinations |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| foundation | 5755 | 253 | 5341 | 0 | 7 | 154 | 933 |
| serialization | 192 | 102 | 48 | 0 | 0 | 42 | 3 |
| storage | 110 | 38 | 72 | 0 | 0 | 0 | 17 |
| transport | 233 | 91 | 134 | 0 | 5 | 3 | 23 |
| node-runtime | 752 | 169 | 554 | 1 | 2 | 26 | 208 |
| consensus | 677 | 170 | 468 | 0 | 1 | 38 | 229 |
| abci | 2136 | 511 | 1609 | 1 | 0 | 15 | 449 |
| constants | 44 | 38 | 6 | 0 | 0 | 0 | 0 |
| Union | 9899 | 1372 | 8232 | 2 | 15 | 278 | 1802 |

* [members](members.tsv.gzip) records each interval, basis, status,
  window, shape representatives, source group and caller, Location and
  string witnesses. A source group is keyed by the registered source
  body SHA-256 over all full-FDE windows and named by its lowest VA.
  Zero group size means no record at the pinned snapshot.
* [external](external.tsv.gzip) gives 93,600 observed edges leaving
  each set, including table candidates and Error upcasts.
  [frontier](frontier.tsv.gzip) gives distinct unresolved owners with
  competing callers and data evidence. Witnesses separated by slashes
  use hex addresses. Caller-only leads remain unallocated.
* [counts](counts.json) includes hashes of the uncompressed TSV files.
  The scan still has 6,334 indirect sites and 9,907 unresolved branch
  sites including imports. Unobserved vtable uses and missing FDEs
  remain possible. A destination can occur in several sets.

## Shared-source controls

4,657 members share a registered source digest with at least one
other full FDE. For 4,255 members those groups have multiple target
reference signatures. [branches.py](branches.py) tests whether that
difference reduces to direct calls or jumps to other copies. It refines
partitions of all 135,313 FDEs until stable, retaining shape, instruction
offsets, kinds, all non-branch references and all destinations except
verified E8/E9 rel32 edges to FDE starts. For these it substitutes the
previous partition of the callee. Identical cycles stay together.
Changing a referenced address or changing LEA to a load splits a test
cycle and its parents.

92 members (43,541 bytes, 88 relocation-qualified and four raw) have
their entire source group in one resulting partition despite distinct
reference signatures. The [216 pair witnesses](pairs.tsv.gzip) include
recursive callee pairs. For example, 0x1c539b0 and 0x2428410 each
call their respective helpers 0x1c546d0 and 0x242a5b0 three times.
A second pass compares instructions and raw bytes for every pair.
Only direct branch fields to equal or paired destinations and RIP
displacements to identical addresses can differ. No registration,
identity credit or interval collapse follows from this test.

4,163 members retain differing signatures after this relaxation.
These are review leads. For example the constants pair 0x14c2880
and 0x57d15b0 still separates because the tables at 0x63fa528 and
0x64b1120 differ in address. Both resolve to the same four strings,
checked here and in [RE-015](../RE-015-node115-chain-name-tables-data/).
Indirect runtime targets, exception behavior, function address
identity and values reached through distinct tables require separate
checks. Next investigate the 17 storage destinations and the remaining
31 storage members with divergent source groups.

## Reproduce

Run at repository root with the pinned history, Linux x86-64,
Python 3.12.3, Capstone 5.0.7, pyelftools 0.33 and rustc/Cargo 1.95.0.
The probe uses the consensus packet's tuple lock, vendored crates,
ThinLTO, overflow checks, 12 node CGUs and three build jobs. No
executable produced by the probe or captured binary is run.

```sh
d=research/work-items/RE-001-node115-latency-buckets
mkdir -p work
python3 -B research/work-items/RE-001-node115-eight-way-closure/scan.py
for pass in 1 2; do
    out=$(mktemp -d work/buckets.XXXXXX)
    bash "$d/build.sh" "$out"
    python3 -B "$d/buckets.py" "$out" > "$out/check.log"
    diff -u "$d/offline.log" "$out/check.log"
done
python3 -B "$d/reconcile.py" > work/buckets-inventory.log
diff -u "$d/inventory.log" work/buckets-inventory.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
