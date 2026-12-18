# RE-004 #3908 · Spot owner conversion with the live slot snapshot

Assets, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 1ea4c907f5. Static only. Addresses are ELF VAs, ends exclusive.

## Evidence

Can the 601-byte owner conversion used in spot preprocessing call both
the matching deque search and the matching 1,409-byte slot collector?
The [earlier converter](../RE-004-node115-spot-owner-converter/) gave
574 bytes with separate tag writes. The [linked batch](../RE-004-node115-spot-batch-linked/)
used a 418-byte tree-only model. This build recovers the shared tag store
at 0x23e0ec5 and verifies both calls through the linked Rust symbols.

The outer iterator calls 0x23e0c90 from 0x22b3e0e. Book+0xe8 selects the
tree on signed negation overflow. The tree compares 20-byte addresses
through the memcmp pointer loaded at +0x5a from GLOB_DAT slot 0x64dfb50.
The other arm calls 0x24c6ea0 at +0x106. It rejects a failed search or
an index at least the length before wrapping head plus index and using a
112-byte stride. At 0x23e0df4 the result supplies the slot tree at +64.
The call at 0x23e0e61 passes two cursors, length and book+128 to 0x22bb2f0.
The result starts with 2 on a miss, 0 on an empty snapshot and 1 on a
populated snapshot. Hits capture the book at +72 and the key at +80.

Both snapshot scans exclude state 2 and byte 1 at slab row+192.
The checker compiles an exclusion of zero instead. After placement the
only changes are at 0x22bb4d7 and 0x22bb6bc, the immediate operands at
+0x1e7 and +0x3cc. The tests also exercise byte 2 as a synthetic control.
The meaning and valid domain of that byte remain inferred.

## Implementation and comparison

[owner.patch](owner.patch) adapts the MIT two-mode selector and lookup
from [the book iterator](../RE-006-i3915-book-user-iterator/) to the
linked batch probe. Only the primary mode feeds convert. The secondary
state fields are hypotheses. The probe retains the actual index search
and rechecks the returned order's owner in the poll. [roots.patch](roots.patch)
shares the u64 sort across crates and exercises reserve on byte and qword
vectors. With an extra slice-to-BTreeSet consumer the small-sort loop
unrolled and the snapshot grew to 1,559 bytes. Three codegen units without
that consumer reproduce both converter and snapshot.

| FDE | Raw equal | RELA fields |
| --- | ---: | ---: |
| 0x23e0c90..0x23e0ee9 | 590/601 | 3 |
| 0x24c6ea0..0x24c7067 | 435/455 | 5 |
| 0x22bb2f0..0x22bb871 | 1355/1409 | 14 |
| 0x2315e80..0x2316480 | 1464/1536 | 21 |
| 0x26f5c10..0x26f5d04 | 212/244 | 8 |
| 0x2359710..0x2359969 | 509/601 | 23 |
| 0x22fe930..0x22fe999 | 84/105 | 6 |
| 0x2313440..0x2313526 | 203/230 | 8 |
| 0x2444c50..0x2444f92 | 802/834 | 8 |

Two builds agree. Nine complete symbols give 5,654/6,015 raw equal bytes,
zero raw-identical bodies. All nine agree after placing the 96 four-byte
PC32, GOTPCREL and PLT32 references with addend -4. The converter fields
are at +0x5d, +0x107 and +0x1d2. Wrong destinations, a one-byte shift
and single-bit edits at every placed position fail. The comparison checks
the linked call destinations, CFI excluding trailing zero padding, LSDA
call sites and action records. The converter has no LSDA. The two inner
drop copies have the same symbol and unplaced code. Counted once.
[bodies.bin](bodies.bin) retains unplaced bytes in table order.
[records.json](records.json) includes offsets, hashes, differences,
frame details, call sites, linked targets and the three unmatched bodies.

The full .text scan outside the three converter operands also finds
0x23e0a30 with identical targets and 0x58ef290 and 0x58ef4f0 with
different search and collection targets. The latter two already have
orderbook windows. The [ownership ledger](../RE-001-node115-function-owners/double-claims.tsv)
has orderbook and exchange claims for 0x23e0c90 and an assets caller.
No window, component reassignment or gate change here.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, pyelftools
0.33, Capstone 5.0.7 and Rust 1.95.0. The script uses the previous
probe's locked dependencies offline, opt-level 3, ThinLTO, overflow
checks and LLVM thresholds 225/480/0. Only synthetic Rust tests execute.
The seven tests include empty, missing and wrapped owners, duplicates,
stale indices, sign-bit ordering, sort lengths, growth and panic cleanup.

```sh
p=research/work-items/RE-004-node115-spot-owner-linked
bash "$p/replay.sh" >work/owner.log
cmp "$p/offline.log" work/owner.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x23e0c90 --stop-address=0x23e0ee9 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x22bb2f0 --stop-address=0x22bb871 artifacts/node/115/hl-node
make verify catalogue-check
```

## Limits

The outer poll measures 453 versus 447 bytes even though the converter
call has the same offset. Reserve and growth measure 127 versus 142 and
206 versus 233 bytes. The earlier batch packet matches those three
separately. Next isolate the codegen-unit placement of rollover and
reserve to recover them alongside this converter. Allocator, sort and
bulk builder internals, diagnostic strings, personality, full unwind
placement, original crate graph, runtime behavior and whole-component
identity remain open. No virtual dispatch was needed for the conversion.
