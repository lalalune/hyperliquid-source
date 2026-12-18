# RE-001 #3929 · EVM vector replacement and the seven component inventories

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Frozen catalogue and Rust source baseline 08da7a1a5ae03232d724406e5f7868e01099226f.
All addresses are ELF VAs with exclusive ends. Static only.

## Evidence for 0x4210ce0..0x4210dfe

Nine calls through the relocated GOT slot 0x64e6e30 reach this 286-byte
FDE. [records.json](records.json) has their instruction bytes, containing
extents, target disassembly, compiled bytes, operand names, offsets and
comparison results. [replay.py](replay.py) checks the slot and instructions.

| Caller | Call sites |
| --- | --- |
| 0x29a6b90 | 0x29a71cb 0x29a76a2 0x29a7a03 |
| 0x5601e50 | 0x5602588 0x5602a67 0x5602dce |
| 0x5605ee0 | 0x560661b 0x5606ad8 0x5606e26 |

At entry, RDI+32 and RDX+16 supply two words. The unsigned sum is
clamped to the maximum on carry and stored to the first location.
The three words at RDX are copied to stack offset 32. The call at
0x4210d30 passes the result slot at RSP+8, the original destination,
the second argument and this copy to [L1Map insertion](../RE-001-i3906-a-vector-insert/).
The previous value's capacity word is negated. Overflow selects the
absent case. Otherwise its length at RSP+24 is subtracted from the
reloaded count with zero on borrow. This order matters. At the maximum
count, replacing one old item with one new item gives maximum minus one.
The stored intermediate count also precedes any unwind from insertion.

Old vector cleanup starts at data+16 and advances by 352, reaching
0x3d85960 at 0x4210d80 and again at 0x4210dcf on the exceptional path.
Nonzero capacities reach sdallocx through 0x64df4a0 with size capacity
times 352. The [Mempool reader](../RE-001-node115-foundation-json-mempool-rows/)
independently associates this cleanup and stride with address_to_txs.
The [map packet](../RE-001-node115-mempool-map-27cb670/) also finds a
len field. Together these support retaining the provisional EVM assignment
as a counted replacement of timestamped transaction vectors. A specific
method name and transaction representation remain inferences.

## Independent comparison and controls

[probe.rs](probe.rs) stages a count after the existing MIT L1Map layout,
using the [insert probe](../RE-001-node115-l1map-insert-cleanup/) and
the [out-of-line destructor witness](../RE-001-i3906-a-vector-insert/).
It asserts pool, vector, item and payload offsets or sizes at compilation.
Two builds agree. The call symbol resolves in the build to the 504-byte
insert candidate, which matches 452/504 raw and 448/448 outside fourteen
four-byte compiler relocations. The third build preserves that comparison.
The check rejects a shifted start and changed first opcode. A neighbouring
slot and a shifted operand fail the address checks. The callback models
only a destructor boundary. No duplicate credit for the insertion.

The new body is **270 versus 286**. It passes the incoming vector directly,
calls insertion at operand +53 and tail-jumps to deallocation. Wrapping
the vector in a single-field type recovers a stack copy and moves the
operand to +77. The target has +81, including two conditional moves at
0x4210d00 and 0x4210d07. The wrapped candidate also totals 270.
Neither gets a normalized score or a registration. Caller identity,
destructor internals, LSDA, exact unwind programs and final linking remain
open. Next isolate why the target shares its return after deallocation.

## Seven provisional inventories

[members.tsv](members.tsv) joins the [previous list](../RE-001-node115-staking-map-closure/)
to the pinned catalogue and applies the four [drop proposals](../RE-001-node115-seven-drop-owners/).
Twelve new first-party entries enter. 0x2eb4e10 now has vendored-crates
evidence. The four proposed glue removals keep their original labels in
records.inventory.removed for review. This yields 3610 + 12 − 1 − 4 = 3617.
No component total or gate was edited.

| Area | Proposed | Raw | Reloc only | Context | Extent miss | Open | Outside | Through dependencies |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| bridge | 345 | 144 | 189 | 0 | 0 | 12 | 55 | 84 |
| evm | 580 | 170 | 338 | 0 | 1 | 71 | 404 | 602 |
| staking | 759 | 344 | 386 | 0 | 6 | 23 | 65 | 119 |
| dex-registry | 619 | 180 | 429 | 2 | 0 | 8 | 280 | 402 |
| l1-shared | 608 | 49 | 511 | 0 | 0 | 48 | 851 | 1168 |
| info-api | 540 | 99 | 434 | 0 | 0 | 7 | 119 | 291 |
| evm-rpc | 166 | 10 | 137 | 0 | 0 | 19 | 243 | 533 |
| Total | 3617 | 996 | 2424 | 2 | 7 | 188 | — | — |

Each physical FDE occurs once. Exact body peers share a raw_group key.
The raw and relocation columns use registered results. Context identifies
two [DEX shims](../RE-001-node115-deployer-pair/) 0x449fd20 and 0x549e040
that share a source with a registered sibling. Replay checks both saved
sources, complete extents, name bytes and distinct branch destinations.
Open means no comparison established by this join. Other unregistered
experiments may exist. Prior evidence keys trace back by address. For
staking, local records.json keys refer to the previous map packet.

Outside counts unallocated FDEs found by following direct and data
references from the members until another registered body. The last
column continues through registered dependencies. Columns overlap across
areas and neither adds ownership. The stop sets preserve catalogue
allocations for the four proposed removals. Anchors, references and
indirect site counts use the [original graph](../RE-001-node115-seven-component-closure/).
Unresolved dispatch, data object boundaries, non-FDE code and overlapping
reachability preclude a full identity denominator.

## Replay

From repository root with the pinned Git object available, Linux x86-64,
rustc 1.95.0, Python 3.12.3, binutils 2.42, pyelftools 0.33 and Capstone
5.0.7. The direct rustc build uses Rust 2024, ThinLTO, opt-level 3,
overflow checks, 256 codegen units and saved objects. Only the MIT
compile-time allocator adapter is needed. No executable runs.

~~~sh
p=research/work-items/RE-001-node115-evm-pool-count
bash "$p/build.sh" poola
bash "$p/build.sh" poolb
bash "$p/build.sh" wrapped --cfg wrapped
python3 -B "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

Use --write to regenerate the records and members. Use --cache only
after scanning the same target. No registry or gate change.
