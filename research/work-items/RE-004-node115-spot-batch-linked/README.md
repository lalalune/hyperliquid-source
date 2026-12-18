# RE-004 #3908 · Spot order batch through the ID index

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 1cc684b138. Static analysis only. Addresses are ELF virtual
addresses with exclusive ends. Subtract 4096 for target .text file offsets.

## Evidence

Can the [collector](../RE-004-node115-spot-order-batch/) keep all four
cleanup paths while calling the full iterator directly? Yes. Both calls
at 0x235972c and 0x23597cc reach 0x22b3d40 in the target. The equivalent
calls in this linked Rust build reach the matching 447-byte body. This
eliminates the previous 62-byte adapter. Three sites in the inner poll
also reach a matching IndexMap search in place of the 93-byte linear
model. The selected functions have prior comparisons. This packet checks
their integration and adds no registry or gate credit.

0x2bb35d7 calls the collector. Its comparisons at +0x21 and +0xc1 read
a dword and accept one. The outer poll calls the inner at 0x22b3d5e,
0x22b3e79 and 0x22b3eb0. On exhaustion it can advance the input by 16,
index a 32-byte pair row and replace the iterator via the
call at 0x22b3e0e (destination 0x23e0c90).
The source Location 0x642d210 names spot_meta.rs line 590 column 25.

The inner poll calls 0x26f5c10 at 0x2315f68, 0x2316168 and 0x231630a.
It checks the returned entry index before loading a slot at entry+16.
An invalid entry uses 0x644ac08 (indexmap/src/map.rs line 762 column 26).
An invalid slot instead skips that ID. The lookup compares eight-byte keys
at entry+8, stride 24, with 16 control bytes per probe. Three checked
additions share the overflow hook at GOT slot 0x64df520. Their distinct
Locations point at hashbrown 0.15.2 raw/mod.rs lines 89, 1886 and 88.
The fourth Location points at indexmap map/core.rs line 59 column 35.
These observations support the ID, slot and owner interpretation from
[the iterator](../RE-004-node115-spot-iterator-compiled/).

## Implementation and comparison

| Role | Target FDE | Raw equal | RELA fields |
| --- | --- | ---: | ---: |
| Batch | 0x2359710..0x2359969 | 509/601 | 23 |
| Outer drop | 0x22fe930..0x22fe999 | 84/105 | 6 |
| Outer next | 0x22b3d40..0x22b3eff | 412/447 | 10 |
| Inner poll | 0x2315e80..0x2316480 | 1464/1536 | 21 |
| Inner drop | 0x2313440..0x2313526 | 203/230 | 8 |
| Tree drain | 0x2444c50..0x2444f92 | 802/834 | 8 |
| Reserve | 0x231e050..0x231e0de | 130/142 | 3 |
| Growth | 0x231dc90..0x231dd79 | 217/233 | 4 |
| ID search | 0x26f5c10..0x26f5d04 | 212/244 | 8 |

[linked.rs](linked.rs) consumes the concrete Option of two integers.
The low dword read depends on this compiler's x86-64 layout. Constant
evaluation checks the size and tags for None and both extreme payloads.
An ordinary Option forwarder gave a byte test against zero on the first
poll in a scratch build. Two codegen units and a separate module for the
batch caller allow internalization of the outer poll. Four units retained
an extra return-pointer move and register changes (453 bytes).
The secondary lookup and function-pointer anchors control code generation.
[index.patch](index.patch) updates a temporary copy of the MIT iterator
probe with the ID hasher and locked dependencies from the
[original-size setter](../RE-006-i3915-orderbook-orig-size/).

Two builds give 4,033/4,372 raw bytes equal. All nine complete object
sections qualify after placing 91 PC32, PLT32 or GOTPCREL fields with
addend -4. No raw-identical functions. [bodies.bin](bodies.bin) stores
unplaced bytes in table order. [records.json](records.json) preserves
symbols, placement targets, differing offsets, CFI and LSDA. Each edge
lists node site, node destination, probe site and probe destination.
The checker verifies 38 transfers between local symbols, including
the one to the unmatched owner conversion. It checks CFI ignoring
trailing zero padding, LSDA headers and call sites, referenced action
records, dynamic slots and the resume PLT. No vtable operands were found.
Wrong references, one-byte shifts and bit edits at every placed position
fail. Nesting the map lookup inside slab.get hoists the slab loads.
That alternative poll still spans 1,536 bytes but only 395 positions
agree raw. The collector, outer poll and ID search still qualify.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7 and Rust 1.95.0. Cache the locked index dependency if needed.
The release builds use ThinLTO, overflow checks and the pair-indices
harness's vendored jemallocator. Only Rust fixtures run. See [offline.log](offline.log).

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-006-i3915-orderbook-orig-size/Cargo.toml
p=research/work-items/RE-004-node115-spot-batch-linked
bash "$p/replay.sh" >work/linked.log
cmp "$p/offline.log" work/linked.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2315e80 --stop-address=0x2316480 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x26f5c10 --stop-address=0x26f5d04 artifacts/node/115/hl-node
make verify catalogue-check
```

The six tests include growth, empty input, stale and missing IDs, side
selection, out-of-range descriptors and exactly one drop on poll panic.
They do not establish runtime equivalence. Source paths, complete
diagnostic data, personality and allocator implementations, the original
crate graph and whole-ELF identity remain open. The tree-only converter
at 0x23e0c90 remains 418 versus 601 bytes. Next integrate the
[owner lookup](../RE-004-node115-spot-owner-converter/) with both owner
representations and the live-slot snapshot.
