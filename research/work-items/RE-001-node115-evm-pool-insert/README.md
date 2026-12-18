# RE-001 #3929 · EVM pool insertion, recursive sort and signed transaction cleanup

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses with exclusive ends. No node or probe execution.

| Function | Start | End | Raw equal | Outside relocation fields | Owner |
|---|---|---|---:|---:|---|
| Conditional insertion | 0x4212270 | 0x42124bd | 517/589 | 513/513 | evm |
| Stable quicksort | 0x424eb60 | 0x424f3b8 | 2007/2136 | 2004/2004 | rust-core |
| Recursive median | 0x435ee10 | 0x435ef7b | 343/363 | 343/343 | rust-core |
| Transaction drop | 0x4233530 | 0x4233820 | 634/752 | 628/628 | rust-core |

## Call paths and field interpretation

The [filter study](../RE-001-node115-evm-pool-filters/) found both flag
values at incoming calls. The zero case at 0x421204a appends directly.
The one case at 0x434db7f first removes expired entries, then appends,
stably sorts, deduplicates adjacent keys and removes the tail beyond
eight. A pool-wide count at +32 uses saturating arithmetic. Both paths
report whether the count is at least 10,000.

The earlier probes emitted 610 and 2532 bytes for the caller. The
[589-byte reconstruction](insert.rs) uses the repository's locked
[transaction model](../RE-011-alt-evm-decoders/harness/) including
the lazy hash and all five variants. A 352-byte row places the signed
transaction at +16. Its nonce and gas price (Legacy and EIP-2930)
or maximum fee per gas (the other variants) reproduce the two key
tables. The u64 ascends and the u128 descends. This supports keeping
the highest fee for each nonce. Those field names are model-based
inferences. This does not prove the original types or conversions.

At 0x4212474 short inputs use 0x436c390. The other branch at 0x4212486
uses 0x64e8fc8 to reach 0x36e2350, then 0x3de7110 at 0x36e2406.
The latter calls 0x424eb60 via 0x64e9780 at 0x3de7275, 0x3de76af,
0x3de7726 and 0x3de79cb. Quicksort uses the same slot recursively at
0x424f089. It can fall back to 0x3de7110 or tail jump to 0x436c390.
Its call at 0x424ed18 reaches 0x435ee10. The median has three self
calls. The separate copies of the field tables at 0x7c9820 and
0x7cb9a0, and at 0x7c97f8 and 0x7cb978, agree across both routines.

Two callers use 0x4233530 at five sites, including insertion's normal
and exception paths. Its four signed branch offsets at 0x7c7c50 match
object relocations into the drop section. The other arm is selected
above tag 3. The 748-byte [other drop](../RE-011-evm-context-seq-2fae280/)
at 0x3d85960 has different code and destinations. Neither contributes
to the first-party denominator.

## Comparisons and controls

Two rlib builds and two ThinLTO builds each reproduce their own set
of 16 object hashes. Only the drop uses ThinLTO. [wire.rs](wire.rs)
takes addresses of two typed wire destructors, keeping them available
out of line. The rlib alone emits 1090 bytes for the signed drop.
This is a specialization experiment. The original build graph is unknown.

[records.json](records.json) and [bodies.bin](bodies.bin) preserve the
raw comparisons. All 3,488 bytes outside 88 four-byte PC32, PLT32 and
GOTPCREL fields agree, with 3,501 of 3,840 raw positions equal.
Every field has addend −4. The verifier checks the resolved operands,
GOT slots, table bytes and panic locations in quicksort.rs and futex.rs.
It checks CFI and the two LSDAs. It rejects a shifted start, truncation
and a one-bit change at every byte including every displacement. No
whole-link, runtime vtable or binary identity claim follows.

Increasing the cap to nine and testing strictly above 10,000 changes
unmasked offsets 336, 371 and 472 of the caller. Sorting fee ascending
instead produces a 2129-byte quicksort. Both controls retain compiler
bytes and fields in the report.

The same builds reproduce 0x43bd240, 0x436c390 and 0x42339f0 outside
relocations. These already have windows. Separate source lengths for
0x3cd2170, 0x3f154c0, 0x3d98660, 0x3d995c0, 0x36e2350 and 0x4233ab0
are 1099, 349, 382, 354, 275 and 175 versus 1096, 340, 385, 355,
258 and 182 respectively. Prior registrations stand on their own
evidence. Inner drift sort 0x3de7110 remains 1568 versus 2259.
Five dynamic cleanup calls at 0x4233568, 0x42335cb, 0x4233603,
0x423367b and 0x42336b0 have unresolved runtime callees. The allocator,
panic routines, imports and transitive callees receive no new credit.

## Proposed physical inventories

The [member list](members.tsv) reruns the [pool join](../RE-001-node115-evm-pool-count/)
against catalogue commit `29d7a775af14e310ab2bf1513db5827a17200885`.
The four proposed drop exclusions still apply. The insertion was already
an EVM member. Its comparison now supersedes the filter experiment's
extent miss. Neither recursive helper nor the drop increases first-party
membership. These counts freeze the outside sets before these three
new dependency registrations.

| Component | Proposed | Raw | Reloc | Context | Miss | Open | Near | Through deps | Slots | Indirect |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| bridge | 345 | 144 | 189 | 0 | 0 | 12 | 54 | 80 | 70 | 217 |
| evm | 581 | 170 | 355 | 0 | 1 | 55 | 393 | 589 | 137 | 1107 |
| staking | 756 | 344 | 388 | 0 | 6 | 18 | 59 | 111 | 195 | 669 |
| dex-registry | 624 | 180 | 438 | 2 | 0 | 4 | 256 | 372 | 106 | 503 |
| l1-shared | 609 | 49 | 512 | 0 | 0 | 48 | 812 | 1064 | 145 | 587 |
| info-api | 534 | 99 | 435 | 0 | 0 | 0 | 113 | 281 | 238 | 503 |
| evm-rpc | 167 | 10 | 142 | 0 | 0 | 15 | 236 | 518 | 109 | 307 |
| Total | 3616 | 996 | 2459 | 2 | 7 | 152 | — | — | — | — |

Each start contributes once across all seven components. The raw_group
column retains exact-body twins at distinct addresses. Two DEX readers
have context comparisons only. Open means no comparison in this join.
Near counts reachable unallocated FDEs stopping at registered code.
Through deps continues through dependencies. These sets overlap.
Slots counts incoming relocated data pointers outside the GOT. Indirect
counts unresolved instruction sites. Neither counts unique functions.

The replay scans the same 135,313 .text FDEs for direct calls, jumps,
GOT references, function tables and possible vtables. It rebuilds the
xref rows in member order and compares 3511 unchanged rows to the
[original edges](../RE-001-node115-seven-component-closure/xrefs.tsv).
[extra-xrefs.tsv](extra-xrefs.tsv) supplies the other 105 rows. Join by
component and start, using only members in this packet. The full edge
digest and per-component counts are in records.json. Panic locations
and string anchors can belong to inlined code. Data object boundaries
are inferred. Unresolved dispatch, non-FDE code and outside ownership
still prevent an identity decision, including for components with all
proposed members compared. No gate or progress total changes.

### Who refers to the unallocated functions?

[Outside references](outside.tsv) gives the first function reached
from a member, including paths through data. It lists source sites
for direct and GOT operands. The path column uses f for a function
and d for an inferred data object, followed by hexadecimal addresses.
Exclusive means the observed non-self function referrers are all
members of this component. Shared includes at least one referrer
outside it. Transitive requires another function on the path. Data
only is a subset of the first two columns with no direct or GOT site.
Only the first two columns have individual rows.

| Component | Exclusive | Shared | Transitive | Data only |
|---|---:|---:|---:|---:|
| bridge | 31 | 11 | 12 | 1 |
| evm | 107 | 78 | 208 | 7 |
| staking | 33 | 16 | 10 | 4 |
| dex-registry | 30 | 40 | 186 | 1 |
| l1-shared | 94 | 31 | 687 | 1 |
| info-api | 26 | 16 | 71 | 3 |
| evm-rpc | 73 | 20 | 143 | 7 |

The first three columns sum to Near. Exclusivity alone cannot assign
ownership. Generic instantiations also occur with one caller. For
example, 0x4233530 has two EVM callers and a matched core destructor.
The two paths through 0x3de7110 show why an unallocated routine may
also be reached through registered dependencies.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, Python
3.12.3, pyelftools 0.33, Capstone 5.0.7 and binutils 2.42. Use the
locked offline dependencies for the existing RE-011 and support probes.
Both profiles use Rust 2024, opt-level 3 and overflow checks.

~~~sh
p=research/work-items/RE-001-node115-evm-pool-insert
bash "$p/build.sh"
python3 -B "$p/replay_insert.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m pytest -q tests/test_vaults_registry_i3925.py tests/test_byte_window_overlaps.py tests/test_mempool_txs_record_115.py tests/test_bridge_i3917_retain_predicates_115.py
make verify catalogue-check reproduce
~~~

Use `--cache` only after a fresh scan of the same image. For regeneration,
use `--write`, then `--register` and `make catalogue`.
