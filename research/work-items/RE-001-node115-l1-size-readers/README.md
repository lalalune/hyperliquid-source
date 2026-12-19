# RE-001 #3929 · Which component reads size in the second Book decoder?

Static Linux x86-64 hl-node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
ELF virtual addresses, ends exclusive. The source and catalogue snapshot is
3cacac2966956ef550cb286e82f4965cff4adae5. This counts proposed members,
including failed comparisons. No new byte credit or gate change.

## Evidence

[callers.tsv](callers.tsv) records 36 sites from 20 parent FDEs.
Book at 0x4095ef0 and BookOrder at 0x409a820 call the first reader.
Book at 0x41177d0 and BookOrder at 0x4025960 call the second.
The third has two sites in PerpData at 0x4124330. None has a mapped
panic Location, address-taken incoming edge or non-GOT RELATIVE slot.

| Complete .text FDE | Sites | Expected table | Formatter | Integer conversion error | Dispatch |
|---|---:|---|---|---|---|
| 0x4216900–0x4216fc1 | 15 | 0x6482f58 | 0x4229370 | 0x41fac70 | 0x7c7630 |
| 0x4217050–0x4217711 | 15 | 0x6482df8 | 0x4229370 | 0x41fac70 | 0x7c76b4 |
| 0x4217720–0x4217ddf | 6 | 0x6483378 | 0x4229970 | 0x41fbb80 | 0x7c7738 |

The first two bodies agree after masking direct call rel32 and RIP
disp32 fields for a target-to-target test. Their only different
destinations are dispatch at +245 and Expected at +953, +1352 and
+1411. All 33 signed dispatch offsets at each table resolve to six
instruction boundaries within its reader. The first two sets of block
offsets agree in order. The signed reader uses +951, +1350 and +1409
for Expected. All three tables have header words 0, 0, 1 followed by a
RELATIVE formatter pointer. Each table also serves eight registered
vendor functions and one assets visitor. These users add no members.

The PC-relative field at formatter +37 selects the format template
for u64 and SzPriv at 0x433b2a or i64 and SziPriv at 0x43ad38.
The calls at reader +599 and +607 select error functions whose +25
fields name failed i64 to SzPriv and u64 to SziPriv conversions
at 0x441439 and 0x441370. The two error functions have exactly these
three readers as direct parents in the graph. The unsigned sequence path
calls 0x3ef2dc0 and the signed path calls 0x3fbc6a0. The paired strings,
conversion paths and private types support assets ownership under the
[quantity reader convention](../RE-001-node115-l1-quantity-json/).
The public market wrappers remain inferred.

## Independent Rust comparison

[build.sh](build.sh) specializes the existing MIT JSON struct model with
two distinct unsigned types and retains a separate signed entry point.
The signed entry is a probe, independent of the PerpData struct layout.
It uses the [assets quantity macros](../RE-004-node115-priv-qty-visitors/)
with the empty suffix kept as a formatter argument and inline(always)
on visit_seq. The locked offline build retains ThinLTO objects with
16 codegen units and overflow checks. No executable is run.

[comparison.json](comparison.json) retains complete target and compiler
bodies, symbols, fields, call sites and the dispatch offsets. Two builds
agree. The unsigned reader initially gave 1,550 bytes with the separate
sequence visitor from the previous packet. Inlining gives 1,759 versus
1,729 at both sites. Signed gives 1,686 versus 1,727. All three
comparisons fail on extent. No reader is truncated, aligned or registered.
Next examine why the unsigned parse_integer paths use separate stack
slots at 0x4216b04 and the negative-number arm, and why error drop at
0x42327b0 stays out of line.

Twelve already registered helpers recompile to 3,606 bytes, 3,315 raw
equal and 3,302/3,302 equal outside 76 four-byte PC32, PLT32 or GOTPCREL
fields with addend -4. Short, long and opcode-corrupted helper controls
fail. Swapping signed and unsigned formatter or error models passes
the code masks but fails the referenced data tests. The script checks
both template strings in the compiler objects. Jump-table placement,
remaining helper bindings including the signed seed, global addresses,
exception tables and unwind equality remain open.

## Provisional inventories

[members.tsv](members.tsv) joins 9,335 first-party catalogue entries,
119 previous unregistered candidates and the three typed readers by
distinct FDE start. Each row includes extent, comparison, provenance,
one graph witness where available, data slots, Locations, decoder text
and mapped seeds. Repeated caller sites do not add members. Disjoint
specializations remain separate even when they share a compiler body.
The catalogue overrides prior assignments, including dependencies.
[changes.tsv](changes.tsv) identifies 102 changed members and seven
exclusions from the prior 9,059. Of 405 additions, 402 come from the
catalogue. Prior ownership and equivalence caveats carry forward.

| Scope | Proposed | Compared | Raw | Relocation only | Different | Length mismatch | Open |
|---|---:|---:|---:|---:|---:|---:|---:|
| action-wire | 4143 | 4132 | 734 | 3397 | 0 | 1 | 11 |
| action-dispatch | 717 | 666 | 29 | 637 | 0 | 0 | 51 |
| exchange | 881 | 873 | 255 | 616 | 1 | 1 | 8 |
| orderbook | 1309 | 1303 | 635 | 640 | 6 | 22 | 6 |
| risk | 906 | 901 | 365 | 511 | 4 | 21 | 5 |
| assets | 822 | 814 | 120 | 690 | 0 | 4 | 8 |
| fees | 419 | 419 | 76 | 337 | 0 | 6 | 0 |
| vaults | 260 | 260 | 245 | 15 | 0 | 0 | 0 |
| Union | 9457 | 9368 | 2459 | 6843 | 11 | 55 | 89 |

[walk.py](walk.py) uses the [ownership graph](../RE-001-node115-l1-ownership/)
over 135,313 unwind intervals, stopping at registered and proposed
owners and the ten tracker exclusions. [pending.tsv](pending.tsv)
keeps predecessor and depth per component. B covers 2,339 destinations
by branches. F adds 33 by code addresses, function pointers and vtable
headers. T tests contiguous possible vtable tails and adds none to the
union. Of 2,372 reachable destinations, 651 are shared across scopes.
Another 229 mapped candidates lack such a path.
[crossings.tsv](crossings.tsv) repeats the [order writer test](../RE-001-node115-l1-order-writers/)
across vendor functions whose observed direct callers are all reached,
with no other observed inbound edges or slots. Its 419 extra destinations
overlap 70 mapped candidates. Together these leave 2,950 unresolved
starts. Branches into PLT, undiscovered indirect edges, mixed ownership,
inlined code and code outside unwind ranges prevent full closure.

## Replay

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33,
rustc 1.95.0 (59807616e), LLVM 22.1.2. Run at repository root with
the snapshot in Git history and fresh build directories.

```sh
set -eu
p=research/work-items/RE-001-node115-l1-size-readers
make fde-index
bash "$p/build.sh" work/sizes80a
bash "$p/build.sh" work/sizes80b
python3 "$p/sizes.py" work/sizes80a work/sizes80b >work/sizes.log
cmp "$p/offline.log" work/sizes.log
python3 "$p/walk.py" >work/sizes-walk.log
cmp "$p/inventory.log" work/sizes-walk.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m pytest -q tests/test_assets_priv_qty_visitors_115.py tests/test_assets_i3908_priv_qty_serde_errors_115.py
python3 tools/byte_window_overlaps.py
make verify catalogue-check reproduce
```
