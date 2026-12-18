# RE-009 #3923 · Tree input for begin-block user pruning

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 591b08e54dd87fe459f0c33d267f03e37391d7d3 with the
[begin-block drivers](../RE-009-abci-begin-drivers/README.md).
What does the grouped visitor pass to the parallel filter?
Two dependencies on the abci begin-block path. Book state ownership
and the [removal operation](../RE-006-user-remove-4ddf270/README.md)
remain separate.

## Evidence

ELF virtual addresses with exclusive ends. [census.json](census.json)
stores complete FDE bounds, raw edges, object fields and frame records.
The lea at 0x54b8710 selects the 28 bytes of `prune_book_empty_user_states`
at 0x929e38. The call at 0x54b87ff reaches the grouped driver
0x5b35340. Its visitor 0x5942dc0 calls 0x5b790b0 at +0xc1, then
0x5428fe0 at +0x144. In 0x5428fe0 a null first word selects
the call at +0x5c to 0x5b3d8e0. The non-null path calls 0x5aabf80.

* 0x5b790b0..0x5b793c0 reads the iterator count at +64, checks
  multiplication by 16 and the allocation limit. Zero count uses
  pointer 8 and zero capacity. The loop computes key pointers at node
  +0x3d0 with stride 20 and value pointers at node +8 with stride 88.
  At +0xcb and +0xcf it stores two pointers per output slot.
  Child edges begin at node +0x4b0. Both unwrap Locations agree,
  including the rustc commit path in alloc's btree/navigate.rs at
  534:47 and 161:36.
* 0x5b3d8e0..0x5b3da09 moves a vector into a local drain and checks
  capacity against length at +0x45. The message at 0x93ed0f agrees.
  The Location at 0x64bcb00 agrees by crate-relative file
  rayon/src/vec.rs and coordinates 197:9. It calls 0x5b39ef0 at
  +0x96 and drops the drain through 0x5b12050 on return and unwind.
  Zero capacity skips release. Otherwise the allocation size is
  capacity times 16.
* In 0x5b39ef0 the instructions at +0x93 load the second pointer and
  OR its words at +0x38 and +0x50. A nonzero result skips the key.
  The flat route via 0x5943f40, 0x5429210 and 0x5b3db60 reaches the
  same predicate in 0x5b38120. The callbacks share 0x5b790b0.

## Implementation and comparison

[pairs.rs](pairs.rs) uses a parallel BTreeMap iterator to prepare
borrowed address and user pairs. A separate export exercises serial
collection in the bridge build. The value words and map variants are
layout hypotheses. The entry functions, predicate and set extension
are context for these two comparisons. The vector bridge also matches
when the user grows from 88 to 96 bytes. The reference builder fails
that control, as expected from its node offsets.

| Start | Raw equal | Outside relocations | Fields |
|---|---:|---:|---:|
| 0x5b790b0 | 757/784 | 748/748 | 9 |
| 0x5b3d8e0 | 257/297 | 249/249 | 12 |

Two builds agree on [bodies.bin](bodies.bin) and the records. Complete
STT_FUNC bodies are compared with four-byte PC32, PLT32 and GOTPCREL
fields, addend -4. LSDA agrees after personality binding to 0x5cad7b0.
The bridge frame agrees. The collector's object CFI has four extra
trailing zero bytes, checked explicitly. The equal-length FDE census
finds one collector and five bridges. Only the grouped route is used.
Substituting any other bridge's helper or swapping the collector's
Locations survives masking. Replaying recorded addresses rejects all
five swaps and all 1081 one-bit mutations. This checks consistency
with observed placement only.

The allocator and unwind import are external. The drain, registry,
allocation error and panic bodies qualify separately. TLS and the
recursive helper differ in this build. All other bridges, including
0x5b3db60, are excluded. No helper credit, vtable, complete linker
layout or gate claim. Next isolate the Vec growth call at
0x5b39ef0 +0xbd and recover the compact collector.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12 and repository
analysis dependencies. The [verifier](verify.py) uses the locked offline
[row-lists](../RE-009-abci-row-lists/README.md) dependencies, Rayon
1.10.0, tikv-jemallocator, rustc 1.95.0, LLVM 22.1.2, edition 2024,
opt-level 3, overflow checks, PIE, ThinLTO, staticlib and saved objects.
The collector uses eight CGUs and the bridge uses two with
`--cfg export_pairs`. Neither probe nor target runs.
See [offline.log](offline.log).

```sh
d=research/work-items/RE-009-abci-begin-pairs
rustfmt +1.95.0 --edition 2024 --check "$d/pairs.rs"
taskset -c 0-3 python3 -Bu "$d/verify.py" >work/pairs26fresh.log
cmp "$d/offline.log" work/pairs26fresh.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x5b790b0 --stop-address=0x5b793c0 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5b3d8e0 --stop-address=0x5b3da09 artifacts/node/115/hl-node
```

To register on a base without these windows use
`bash "$d/register.sh"` followed by `make catalogue`.
