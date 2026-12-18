# RE-001 #3929 · Order ID insertions in the exchange and orderbook inventories

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs with exclusive ends. Catalogue baseline
`c1a84046ffbed5817e74263c8485f2e4b250b5a0`.
Which callers use the slot insertion, and which of the two integer-key
maps receives the wider value?

## Evidence

[paths.log](paths.log) traces direct calls from two Book readers
0x49c4280 and 0x4ad3210 through 0x4923c60, and from the UserCloidTracker
reader 0x489fc10 through 0x4c08c60. The latter two MessagePack
deserializers have the same 2,288-byte extent. Both match the corresponding
compiled roots outside relocations, including their unwind comparisons.
The emitted SeqAccess and Copied visitor references resolve to distinct
pairs. Each visitor calls its pair's common insertion exactly once.

| Model | Root | Sequence visitor and call | Byte visitor and call | Insertion |
|---|---|---|---|---|
| Oid to BookOrderKey | 0x4923c60 | 0x4edd1e0 at 0x4edd2bd | 0x4ed9090 at 0x4ed91d4 | 0x4eeed90 |
| Oid to Cloid | 0x4c08c60 | 0x4ee2150 at 0x4ee223b | 0x4edcf20 at 0x4edd06c | 0x4ef3170 |

The first insertion has four additional direct callers. Each calls
0x5911890 or 0x5911b30 and forwards RAX in RCX at the call to 0x4eeed90.
[engines.json](engines.json) records those instructions, hashes, incoming
edges, data references and panic Locations. The [earlier slot study](../RE-006-node115-twin-caller-index-use/README.md)
identifies the returned index. This comparison connects the order-placement
and deserialization paths through the same compiled insertion.

The four FDEs have mixed Locations, including four orderbook references
each. Membership in the [book and slab inventory](../RE-006-node115-orderbook-mapped-inventory/inventory.tsv),
the append-to-insert data flow and distinct callers support counting them
under orderbook. The 16,153-byte pair 0x5901dd0 and 0x5909b30 and the
15,921-byte pair 0x5905cf0 and 0x590da50 have different bytes, disjoint
incoming edges within each pair, and different callees. Count all four
once each, 64,148 bytes **uncompared**. Their recovered behavior does
not give raw or relocation credit.

## Implementation and comparison

[build.sh](build.sh) uses the existing MIT SeqMap model, vendored
indexmap 2.10.0 and hashbrown 0.15.2, and the MIT single-u64
[OrderId hasher](../RE-006-slot-insert-4eeed90/insert.rs) for the two
FastSeqMap instantiations. Only the hasher is reused from that probe.
Its separate 948-byte negative result still stands. The control uses
the same SeqMap build with rustc-hash 2.1.1. Both builds use rustc
1.95.0 ThinLTO, release overflow checks, 16 codegen units and 5 for
alt_state_decode. These settings are probes. No captured or rebuilt
program runs. Upstream terms apply.

| Insertion | Bytes | Raw equal | Equal outside fields | Fields | Control difference |
|---|---:|---:|---:|---:|---|
| 0x4eeed90..0x4eef13b | 939 | 837 | 835 | 26 | +41 |
| 0x4ef3170..0x4ef351c | 940 | 838 | 836 | 26 | +40 |
| Total | 1879 | 1675 | 1671 | 52 | |

[census.json](census.json) retains both builds' unplaced instruction
streams, target bytes, binding records, CFI and the mismatched visitor
extents. The two hasher choices differ only in the rotate immediate,
26 versus the target's 20. This supports the inferred single-u64 hash
operation without identifying a specific upstream version. Both
insertion symbols span complete FDEs and have no LSDA. Two independent
builds of each configuration must agree. The only masks are emitted
four-byte PC32, PLT32 and GOTPCREL fields with addend -4. A flipped bit
at each field changes the destination. Code flips including the rotate
immediate fail the comparison.

The two reserve helpers at 0x5963980 and 0x5963800 match outside
relocations. All eleven source Location suffixes, lines and columns
agree per insertion. Directory prefixes differ. The GOT slots select
grow and rehash at 0x43bbf00 and 0x3ed9150 for BookOrderKey, 0x43bbe20
and 0x3edd130 for Cloid. Those bodies and the panic implementations
remain outside the build comparison. Linked destinations are checked
against the target, with no independent placement prediction.

## Boundary and proposed counts

[families.tsv](families.tsv) covers all 64 callers of 0x4efeeb0 that
contain both duplicate-key immediates. Each has one incoming parent,
no non-GOT data slots and no first-party Location. The parents form
32 pairs of visitors. Within each pair, exactly one common direct
callee itself calls both reserve helpers. The three other capacity
callers are recorded separately. All 64 visitors (61,499 bytes) were
bracketed action-wire residuals. The common structure supports shared
map decoding. Neither the visitor ownership nor a concrete payload type
is proven by this pattern alone. Hold them outside the action-wire
count. Four unequal visitor extents are explicit negatives here.
The two insertions count under vendored-crates, with orderbook and
exchange research allocations. No new first-party byte credit.

Apply [delta.tsv](delta.tsv) by start to the [quote-key inventory](../RE-001-node115-l1-quote-keys/README.md).
The snapshot adds 51 registered members plus the four open engines.
The graph checks all 135,313 unwind extents and stops at allocated code
and the same ten held boundaries as the preceding inventory. The last
three numbers per component in paths.log give unassigned reachability
by direct branches, then code addresses, data and vtable slots, then
possible table tails. The union has 3,069 unassigned FDEs. None of the
64 visitors occur in that union or the owned set.

| Component | Proposed | Raw | Relocation only | Different | Unequal extent | Uncompared |
|---|---:|---:|---:|---:|---:|---:|
| action-wire | 3986 | 716 | 3258 | 0 | 0 | 12 |
| action-dispatch | 690 | 29 | 601 | 3 | 0 | 57 |
| exchange | 722 | 247 | 466 | 0 | 1 | 8 |
| orderbook | 1149 | 333 | 809 | 0 | 0 | 7 |
| risk | 891 | 365 | 495 | 4 | 21 | 6 |
| assets | 718 | 120 | 589 | 0 | 1 | 8 |
| fees | 388 | 76 | 304 | 0 | 8 | 0 |
| vaults | 260 | 203 | 56 | 0 | 0 | 1 |
| Total | 8804 | 2089 | 6578 | 7 | 31 | 99 |

8,705 compared including 38 failures. Registry classifications retain
the unresolved shared-source and placement questions. Indirect calls,
helper closure, unresolved ownership and whole-node identity remain open.
No gate or denominator edit. Next compare the unregistered paired
destination 0x4ef04f0 and its callers 0x4ed74f0 and 0x4ee08d0.

## Reproduce

From repository root with pinned history, Linux x86-64, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33. The first build supplies the control.

```sh
make fde-index
p=research/work-items/RE-001-node115-l1-oid-pairs
bash research/work-items/RE-001-node115-l1-insert-questions/build.sh
bash "$p/build.sh"
python3 "$p/pairs.py" >work/oid-pairs.log
cmp "$p/offline.log" work/oid-pairs.log
python3 "$p/paths.py" >work/oid-paths.log
cmp "$p/paths.log" work/oid-paths.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py"
make catalogue
python3 tools/byte_window_overlaps.py
make verify catalogue-check reproduce
```
