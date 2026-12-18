# RE-006 #3915 · Two book removals with separate tree deletion

Orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
ELF virtual addresses. Baseline 1885f30f46 with the lane's
[direct cleanup probe](../RE-006-level-remove-2dc9800/README.md).
Static analysis only.

## Evidence

Can one compiled Rust specialization account for the full extents at
0x4dde9a0 and 0x4dded40, including the conversion and unwind paths?
Earlier [flat](../RE-006-node115-book-level-removal/README.md) and
[tree](../RE-006-node115-book-tree-level-removal/README.md) observations
describe parts of the second body. Both complete FDEs are compared here.

| Extent | FDE | Callers and offset | Tree removal | Collector | Level cleanup |
| --- | --- | --- | --- | --- | --- |
| [0x4dde9a0,0x4dded38) | 0x12fa920 | 0x58e2a80 and 0x58e36c0 +0x73c | 0x51d8cd0 | 0x5ba5d90 | 0x4dfe080 |
| [0x4dded40,0x4ddf0d8) | 0x12fa96c | 0x58e1400 and 0x58e1f40 +0x6d6 | 0x51d6200 | 0x5b88b10 | 0x4de7ea0 |

Each call is reachable from its caller's entry. All four callers reference
the same relocated Location at 0x64a3508 for l1/src/book/level.rs 32:54
and test the returned tag against 2. Only the call edges, tag checks
and attribution are used from those callers. Neither caller bodies nor
helpers receive additional credit.

* +0x18..+0x1b selects tree storage on subtraction overflow. +0x1d
  passes the descriptor at map +8. After the call at +0x26, +0x2b
  reloads count at map +24 before +0x2f jumps to +0x1d3. The tree
  path checks conversion independent of the returned tag.
* Compact search at +0x3a calls 0x57f3ce0. The miss at +0x45 writes
  2 and skips conversion. +0x7f and +0x83 together scale by 136.
  The move at +0x13a calls 0x5811830.
* +0x1d3..+0x1ef checks the tree sentinel and unsigned count below
  32. A tree of length 31 converts. Length 32 skips conversion.
  +0x1fd and +0x205 clear root and count before the collector at
  +0x279. +0x288 reloads the root. The old iterator drops at +0x2df.
* LSDA 0x3795f4 and 0x37961c select +0x376 on collection unwind
  and +0x35e on iterator unwind. The latter installs the same 19 bytes
  of deque assignments at +0x361 as the normal path at +0x2e4.
  The dword tag check at +0x379 skips the direct cleanup for 2.
  A second panic goes to +0x392. All 196 instructions per FDE are
  structurally reachable from entry or the three landing pads when
  calls may return.

## Implementation and comparison

[verify.py](verify.py) builds the same MIT Rust hybrid map, level layout
and demotion invariant as the direct cleanup probe. An independently
authored non-inlined generic remove_tree delegates to BTreeMap::remove.
Compiling the rlib with -Crelocation-model=pie yields a direct call at
+0x26. Without it the instruction becomes ff 15 with GOTPCREL at +0x28
and the extent grows to 921 bytes. This is a build hypothesis. The
exact original type names, crate partitions and flags remain unknown.

Two fresh builds agree. One unlinked body has 894/920 equal bytes against
each target. Seven R_X86_64_PLT32 fields use target-derived destinations.
One GOTPCREL uses the unique RELATIVE slot 0x64df4c0 for panic_in_cleanup.
Placement uses S+A-P with A=-4. Both distinct FDEs match all 920 bytes
with no masks. CIE and CFI agree after checking frame references and
personality separately. The two LSDAs match including padding.
[windows.json](windows.json) retains hashes, compiler bytes, fields,
bindings, unwind data and helper records. [bodies.bin](bodies.bin) holds
the two placed bodies in table order. [offline.log](offline.log) records
the differences and errors rejected, including swaps of each of the three
differing call targets, all eight relocation mutations, tag, stride, count,
root, install and cleanup mutations, truncation and damaged CFI and LSDA.

Search matches raw and wrap_copy matches outside 36 relocation bytes.
The same build differs in length for tree removal (271 vs 602), collector
(1,706 vs 742), iterator destruction (992 vs 1,030) and Level cleanup
(210 vs 243). The table records call bindings only. No transitive helper,
vtable, data, runtime, whole-component or whole-ELF claim. No gate change.
Next isolate the priority tree loop in iterator destruction at 0x5252e30.

## Reproduce

From repository root with work/ available, Linux x86-64, Python 3.12,
Capstone 5.0.7, pyelftools 0.33, rustc +1.95.0 edition 2024, -O,
overflow checks, four codegen units. The rlib uses LLVM inline-call-penalty=15
and PIE. The ThinLTO staticlib saves objects. Direct rustc with sysroot
only. Neither compiled probe nor captured code runs.

```sh
p=research/work-items/RE-006-level-remove-4dde9a0
python3 -B "$p/verify.py" --rebuild >work/tree-rebuild.log
cmp "$p/offline.log" work/tree-rebuild.log
python3 -B "$p/verify.py" >work/tree-replay.log
tail -n+2 "$p/offline.log" | cmp - work/tree-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Initial generation uses --write and shard registration uses --register.
