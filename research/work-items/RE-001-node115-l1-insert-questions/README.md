# RE-001 #3929 · Three insertions behind six action-wire residuals

Linux x86-64 hl-node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs, exclusive ends. Source base 6d14818757521dae866a98111cef91987d2bd086.
Do the six intervening bodies marked `action_wire_bracketed_residual`
in the [action-wire map](../RE-010-node115-action-wire-mapped-inventory/inventory.tsv)
belong to action-wire? Which implementation takes their key/value pairs?

## Evidence

[boundary.tsv](boundary.tsv) lists the nine .text FDEs, incoming calls,
children and outside destinations. The three registered rmp-serde
`any_inner` roots have 2,433 bytes each and identical unlinked code.
The two visitor destinations differ per root. Each pair goes on to a
single distinct insertion, with three cleanup calls to the same destructor.
The ELF graph over 135,313 ranges has no other incoming edges or non-GOT
address slots for these nine functions. This does not exclude computed calls.

| Model | Root | SeqAccess call to insert | Copied-byte call to insert | insert_full | Destructor |
|---|---|---|---|---|---|
| SettledQuestionSpec | 0x4a45aa0 | 0x4ed7aa7 | 0x4eda0f2 | 0x4ee94e0 | 0x4e52470 |
| PerpUserState | 0x4a3bac0 | 0x4ed6859 | 0x4ed5c63 | 0x4eeccf0 | 0x4e515c0 |
| QuestionSpec | 0x48c6360 | 0x4edfdff | 0x4ee1711 | 0x4ef1b70 | 0x4e51ff0 |

The [earlier cleanup study](../RE-002-node115-indexmap-insert-cleanup-link/README.md)
used the first and last insertions as outside witnesses. This comparison
builds their bodies. In each root the emitted visitor references select
the two target FDEs. In each visitor the two overlapping immediates
`duplicat` and `cate key` agree with the reconstructed SeqMap rejection
path. The rebuilt visitors reference the corresponding insertion symbol.
All six visitor extents differ, as recorded in [offline.log](offline.log).
There is no aligned comparison or credit for them.

## Implementation and comparison

[build.sh](build.sh) uses the repository's MIT
[SeqMap model](../RE-001-node115-foundation-seqmap-json-visitors/harness/l/src/exch.rs)
and its locked dependencies. The control uses indexmap 2.7.1. In a temporary
copy the second pair of builds switches to vendored 2.10.0 and keeps
hashbrown 0.15.2. Upstream terms apply. Both are independent pairs of
offline rustc 1.95.0 ThinLTO builds with overflow checks, 16 codegen
units and 5 for alt_state_decode. No linked program runs.

| Insertion | Bytes | Raw equal | Equal outside fields | Fields | LSDA sites |
|---|---:|---:|---:|---:|---:|
| 0x4ee94e0 | 1686 | 1564 | 1562 | 31 | 8 |
| 0x4eeccf0 | 1829 | 1704 | 1701 | 32 | 9 |
| 0x4ef1b70 | 1809 | 1687 | 1685 | 31 | 8 |
| Total | 5324 | 4955 | 4948 | 94 | 25 |

[census.json](census.json) retains both byte streams, version controls,
object relocations, decoded target destinations, caller comparisons and
unwind records. The only masks for the insertions are emitted four-byte
PC32, PLT32 and GOTPCREL fields with addend -4. A flipped bit at each
field changes the binding. Four fixed code flips per body fail. CFI and
decoded LSDA sites agree for all three insertions and all three roots.

The unlinked insertion bytes are identical across versions. The source
Locations at 0x649e990 and 0x649e978 distinguish them. Version 2.7.1 gives
347:56 and 530:19, while 2.10.0 gives the target's 344:56 and 527:19.
All eleven file suffixes, lines and columns agree for 2.10.0 after following
the source file relocations including the +101 string pool addend. Path
prefixes and lengths differ. Both 16-byte constants agree. The path
evidence does not uniquely identify an upstream version.

The three destructor bodies and two reserve helpers agree outside
relocations. At 0x4ecead0 the 471-byte hash writer differs at +35, with
0xf8 in the object and 0xfb in the target. Grow and rehash GOT slots are
checked through their relative relocations. Their implementations, the
remaining helper graph, import implementations, placement, and whole-node
equivalence stay open. Destination checks use the linked target as evidence
and do not independently predict link addresses.

## Capacity control

[capacity.sh](capacity.sh) repeats the 2.10.0 build twice with a single
inline hint on RawTable::with_capacity_in in a temporary hashbrown copy.
This restores all six visitor lengths and all six insertion call offsets.
The 325-byte capacity helper 0x4efeeb0 matches in the same builds outside
seven relocations. The visitor calls are indirect through GOTPCREL
where the target uses a direct E8 call. The first pair-sequence site
0x4ed78e7 starts at +103 in both, with object bytes ff 15 and target e8.
There are further differences. [capacity.json](capacity.json) preserves
the complete negative comparison and field positions. Symbol spelling
is excluded in this control because temporary paths change the crate IDs.
No TLS relaxation or other masking is used to claim these visitors.
This supports the [foundation SeqMap family](../RE-001-node115-foundation-seqmap-bin-visitors/README.md)
as their likely owner.

## Inventory result

Count the three insertions once each under vendored-crates. Research
allocations are exchange and orderbook based on payload models. No new
first-party bytes. The six callers look like shared SeqMap visitors. Hold
them out of action-wire pending a full match. Their only known parents
are dependency readers. The [quote-key inventory](../RE-001-node115-l1-quote-keys/README.md)
already stopped there. [boundary.log](boundary.log) replays its pinned
graph after excluding the collector. The eight proposed counts stay
3,970 action-wire, 690 action-dispatch, 722 exchange, 1,121 orderbook,
885 risk, 715 assets, 386 fees and 260 vaults. Of 8,749 disjoint rows,
8,652 have comparisons including 35 failures. 97 lack comparisons.
The 3,146 reachable unassigned FDEs exclude the nine reviewed here.
No gate or progress change.

## Replay

From repository root on Linux x86-64 with pinned history, Python 3.12.3,
pyelftools 0.33 and Capstone 5.0.7. Run after generating the FDE index.

```sh
p=research/work-items/RE-001-node115-l1-insert-questions
bash "$p/build.sh"
bash "$p/capacity.sh"
python3 "$p/capacity.py" >work/insert-capacity.log
cmp "$p/capacity.log" work/insert-capacity.log
python3 "$p/compare.py" >work/inserts.log
cmp "$p/offline.log" work/inserts.log
python3 "$p/boundary.py" >work/insert-boundary.log
cmp "$p/boundary.log" work/insert-boundary.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py"
make catalogue
python3 tools/byte_window_overlaps.py
make verify catalogue-check reproduce
```

Next test whether a local capacity monomorphization gives direct calls in the six SeqMap visitors
and determine whether the hash writer can be reproduced in the same build.
