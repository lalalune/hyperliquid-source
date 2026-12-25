# RE-009 #3923 · Tree insertion and deque cleanup for filtered rows

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline ba7c4626f772dc9b39425fe6d1e895ba48f912c1 plus the
[filtered map](../RE-009-abci-filtered-map/README.md). Which storage
helpers does the owned 136-byte row specialization actually reach?
All six are shared library dependencies. Their allocation to abci
follows the constructor call chain. Exclusive ownership is unknown.

## Observations

At 0x4da8fb0 the constructor calls 0x5161b10, whose call at
0x5161bec reaches the bulk insertion loop. The other path calls
0x4ded5a0 at 0x4da903b. Its call at 0x4ded5a7 selects the deque
destructor. The [records](census.json) include these parent edges,
ELF FDEs, original comparisons, relocation bindings and frame data.
All addresses are virtual, ends exclusive. Names describe the Rust probe.

| Call site | Start | End | Probe symbol | Raw equal | Outside fields | Fields |
|---|---|---|---|---|---|---|
| 0x5161bec | 0x4d00af0 | 0x4d016a6 | NodeRef::bulk_push | 2875/2998 | 2874 | 31 |
| 0x4d00ce4 | 0x4d5f120 | 0x4d5f43a | DedupSortedIter::next | 785/794 | 782 | 3 |
| 0x4d01691 | 0x4c2f3f0 | 0x4c2f49f | DedupSortedIter drop glue | 158/175 | 155 | 5 |
| 0x4c2f403 | 0x59ce240 | 0x59ce340 | IntoIter::drop | 250/256 | 248 | 2 |
| 0x4c2f492 | 0x4c2b900 | 0x4c2b98c | Nested Option drop glue | 132/140 | 132 | 2 |
| 0x4ded5a7 | 0x585ba80 | 0x585bc1f | VecDeque::drop | 409/415 | 407 | 2 |

## Reconstruction and controls

The [verifier](verify.py) compiles the existing filtered-map probe
twice and follows object relocations from its constructor. No extra
export or layout change is needed. The BTreeMap iterator buffers an
owned entry during bulk insertion. Its cleanup separates the remaining
vector iterator from the buffered entry. The upstream constructor
already compacts equal keys, so this second iterator alone cannot
establish which duplicate wins.

The six whole STT_FUNC bodies have 4609/4778 equal raw bytes, none
raw-equal. All 4598 bytes outside 45 four-byte PC32, PLT32 and
GOTPCREL fields agree. Each addend is -4. Decoded target operands
are checked independently against the saved address sequence.
Reapplying them to a temporary copy checks placement only.
The three assertion messages match in full. All four Location records
resolve to the same alloc btree/node.rs path and line/column pairs
367/9, 698/9, 1538/13 and 240/77. LSDA matches throughout.
After mapping rust_eh_personality to 0x5cad7b0 where present,
the frame comparison reports padding for bulk_push and equality
for the other five.

Each probe is compared with every equal-length FDE. The only second
hit is 0x24fdd00 for deque cleanup. It is excluded by the parent
call destination. Flipping one bit at every position breaks either
the unmasked comparison or the decoded destination check. See the
[compact run](offline.log) and [unplaced bodies](bodies.bin).

## Reproduce

From the repository root on Linux x86-64, use the filtered-map
packet's locked offline dependencies and Rust 1.95.0 build recipe
with eight codegen units, linker-plugin LTO rlib and ThinLTO cdylib.
Only the independent boundary tests execute.

```sh
p=research/work-items/RE-009-abci-filtered-map
d=research/work-items/RE-009-abci-filtered-storage
rustc +1.95.0 --edition 2024 --test "$p/boundaries.rs" -o work/filtered-map-tests
work/filtered-map-tests
taskset -c 0-3 python3 -Bu "$d/verify.py" >work/storage.log
cmp work/storage.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

On a base with the filtered-map windows only, add these six with
`bash "$d/register.sh"` and `make catalogue`. The prior value drop
0x4c34ff0 and both intermediate callers receive no additional credit.
Bindings to allocator, panic, unwind, imported memory functions and
personality do not prove their bodies. Collector 0x5b34100 and
projection semantics remain open. No vtable, whole ELF or gate claim.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-9): build_delta in census.py now tags a window rust-core when its recorded symbol is core::ptr::drop_in_place glue (registry rule, RE-002-node115-alloc-owner-corrections-4), otherwise as before; the registry shard was retagged to match. census.json and bodies.bin are unchanged; census.py main was not rerun.
