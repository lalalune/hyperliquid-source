# RE-001 #3929 · Margin tables and eight L1 function inventories

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis. All addresses are ELF virtual addresses with exclusive ends.
The source and catalogue reference is `1f0f5564caf627047973d7736eff1c40ec380767`.
The parent is the [7,320-member L1 study](../RE-001-node115-l1-ownership/order/README.md).
New code is MIT. No progress or identity gate is requested.

## Observations

The [snapshot study](../RE-007-node115-margin-table-snapshot-load/README.md)
identified the ten readers. Here the graph over all 135,313 .text FDEs
confirms exactly those ten incoming branches to 0x3896d80. Each reader
contains one call through GOT 0x64e4ce8, the only RELATIVE pointer to that
body. [summary.json](summary.json) records the reader extents, raw sites,
other branches and competing owners. Only 0x274f2a0, 0x38b6670 and
0x4d72020 have risk comparisons in this snapshot. Seven callers remain
unallocated here. Their codec context alone cannot establish ownership.

At 0x3896d97 the converter loads the metadata at +48 before the two owned
buffers. It forms two identical ranges at a stride of 24, sets skip to one
and provides a single absent terminal successor. The first call at
0x3896dfb collects 40-byte rows through 0x3db1790 and 0x37c0740. This uses
the shifted zip expression of the MIT [tier fold](../RE-007-i3916-risk-tier-links-37c0740/README.md).
0x3896e0a then calls the same builder as 0x38dfd1a in the built-in table
initializer. These are its only two incoming branches. The result has the
description at +0, map at +24 and metadata at +56. Cleanup distinguishes
zero capacity and releases the original tier vector on success or unwind.

The builder skips sorting below two rows. For 2 through 20 it uses
0x4370370, and at 21 it selects GOT 0x64e9120 → 0x36eac80. The dedup call
at 0x3cc5bfe swaps the last equal value into the retained row. The length
comparison at 0x3cc5c0e is after deduplication. At 64 it still makes a
VecDeque and calls 0x4565590 with minimum zero. At 65 it collects into a
BTreeMap via 0x387b360. The output can distinguish a present successor
with lower bound zero from the final absent successor. The existing
[opaque-row holdout](../RE-001-i11391-w12n23-risk-avx/README.md) gave 221
or 186 bytes for dedup. Typed rows in this build give all 249 bytes raw.

## Implementation and comparison

[margin.rs](margin.rs) and [tiers.rs](tiers.rs) form an independent probe
using the installed Rust standard library and external jemalloc declarations.
The upstream stable sort instantiation, field order and codegen settings
are hypotheses. The original crate graph and private type names are unknown.
No Cargo workspace, patched machine code, placed operands or target execution.
Two independent builds reproduce [the records](comparison.json). Columns in
[offline.log](offline.log) give start, object and target lengths, raw equal,
equal outside relocations and total outside relocations. The archive is
read as data.

| Complete FDE | Object role | Raw equal | Outside relocations | Allocation |
|---|---|---:|---:|---|
| 0x3896d80..0x3896ebb | snapshot conversion | 289/315 | 287/287 | risk |
| 0x3cc5bd0..0x3cc5cf6 | tier map construction | 269/294 | 266/266 | risk |
| 0x3db1790..0x3db1954 | Vec SpecFromIterNested | 425/452 | 424/424 | rust-alloc |
| 0x3d9a120..0x3d9a219 | Vec dedup_by | 249/249 | 249/249 | rust-alloc |

Only these four enter [bodies.bin](bodies.bin), as unlinked compiler output
in record order. They add 609 first-party and 701 dependency bytes. The
allocation of 0x3cc5bd0 to risk follows both callers and the concrete tier
type. The foundation inventory had only a bracket there. Other first-party
L1Map specializations can share the algorithm. At 0x3db1790 and 0x3d9a120
the matched symbols identify alloc generics, despite risk-only caller or
inventory labels. No separate count for inlined closure code.

The same build reproduces four previously compared dependencies, 0x37c0740
and 0x4370370 raw, 0x43bd910 and 0x4565590 outside relocations. Objdump
labels in the stripped capture are unnecessary. The verifier follows
symbols from the converter to each callee, so the second byte-identical
insertion sort in the object earns no extra count. For these eight bodies
it compares full STT_FUNC lengths to decoded FDE ranges, masks only actual
four-byte PLT32 or GOTPCREL fields with addend -4, and checks each call,
RELATIVE pointee or dynamic import. A bit flip at every byte position
fails either comparison or destination validation. Removing the first
available relocation fails for each body with operands. CFI matches after
excluding record length, CIE reference, PC, personality and LSDA address
fields and terminal zero padding. The converter and fold have four extra
source padding bytes. The four present exception tables match including
their action bytes. The target personality slot is 0x64efa28 → 0x5cad7b0.
No comparison of the personality implementation or linked frame layout.

The control uses local sorting and takes metadata last. The builder loses
one byte at the direct sort call (293 vs 294) and the converter differs at
20 unmasked positions despite equal length. The normal BTreeMap constructor
is 393 vs 394 bytes, with a direct driftsort call where the target uses
0x64e93b0. A separate four-unit probe of the built-in initializer
0x38dfb50..0x38e00fa gives 1,451 vs 1,450 bytes. Its BTreeMap iterator
collector at 0x3db1bd0..0x3db1e81 does match 633/633 outside 14 fields.
That prior alloc window receives no new credit. Its unwind is open.
Unequal extents are retained whole without alignment or byte credit.

## Proposed counts

[members.tsv](members.tsv) has one row per included start with end,
prior allocation, evidence, comparison, normalized shape representative,
one witness, data slots, panic locations, decoder literals and independent
owner rule. [held.tsv](held.tsv) lists the 4,310 contrary or additional
claims by the [owner study](../RE-001-node115-function-owners/README.md).
These are outside the indicated owner's proposal and can be inside another.
The table is a work allocation with open boundaries.

| Component | Proposed | Raw | Reloc only | Unequal length | Other difference | Uncompared |
|---|---:|---:|---:|---:|---:|---:|
| action-wire | 3443 | 601 | 2835 | 0 | 0 | 7 |
| action-dispatch | 688 | 41 | 582 | 0 | 0 | 65 |
| exchange | 588 | 228 | 352 | 0 | 0 | 8 |
| orderbook | 917 | 224 | 689 | 0 | 0 | 4 |
| risk | 788 | 364 | 413 | 5 | 1 | 5 |
| assets | 584 | 112 | 467 | 0 | 0 | 5 |
| fees | 313 | 79 | 231 | 3 | 0 | 0 |
| vaults | 248 | 150 | 97 | 0 | 0 | 1 |

The pinned catalogue takes priority at the identical complete FDE, then
the packet results apply. 18 partial or non-FDE registry entries are
excluded. Of 7,569 proposals, 1,799 are raw, 5,666 relocation-only,
eight unequal length, one different at equal length (0x3bf61d0) and 95
uncompared. The parent had 356 disagreements and four unknowns against the
independent labels. The revised list has 432 disagreements and 18 unknowns.
An inherited raw label can depend on placement or shared-source assumptions.
These counts do not certify those assumptions.

The [inventory replay](inventory_delta.py) follows direct branches and
resolved GOT calls (B), address-taken functions (A), relocated pointers
(P), likely vtable slots (V) and uncertain tails (T) separately. It stops
at prior or registered owners and explicitly excluded library candidates.
A further 4,179 distinct reachable FDEs remain outside. Normalized shapes
zero rel32 branch and RIP displacement operands for grouping only.
3,141 shapes cover the 7,569 disjoint ranges. Different monomorphizations
at distinct VAs remain separate. Non-FDE bodies, dynamic dispatch, remaining
helper code and data identity stay open. Next isolate the built-in loop's
stack layout and the tree constructor's upstream sort instantiation.

## Replay

Linux x86-64, Python 3.12, Capstone 5.0.7, pyelftools 0.33, GNU ar and
rustc 1.95.0. Run at repository root with the reference Git object, the
pinned owners.tsv.gz materialized or in the local Git LFS cache and the parent packet.
Rust flags are in [rebuild.py](rebuild.py), edition 2021, -O, overflow
checks, ThinLTO and 16 codegen units except the separate four-unit probe.
No produced or captured executable is run.

```sh
p=research/work-items/RE-001-node115-l1-margin-closure
python3 "$p/rebuild.py" >work/replayed8.log
cmp "$p/offline.log" work/replayed8.log
python3 "$p/inventory_delta.py" >work/replayed8inv.log
cmp "$p/inventory.log" work/replayed8inv.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m pytest -q tests/test_identity_readiness_115.py tests/test_component_denominators_115.py
python3 "$p/register.py"
make catalogue
python3 tools/byte_window_overlaps.py
make verify catalogue-check
make reproduce
```

The registrar checks every shard for conflicts and uses the existing
census registrar for the delta. It limits registration to fp-risk and
dep-rust-alloc-02. Replaying on an occupied range from another packet must
stop for review. No imported evidence is modified.
