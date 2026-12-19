# RE-009 #3923 · ABCI spot-book side visitor

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference main 7abdf5971d. How does the array in the first child of
the [spot book](../RE-009-i11359-compact-spot-books/README.md) visit
its two sides? This closes the upper 475-byte case left open by the
[tail jump survey](../RE-009-node115-abci-root-thunk-visitors/offline.log).

## Evidence

ELF VAs, exclusive ends. [census.json](census.json) preserves each
STT_FUNC comparison, FDE, operand, instruction bytes, bindings and frames.
The book visitor references 0x64b6d30 at 0x59686a6. The descriptor
has size 64, alignment 8, visit 0x5106a30 and constructor 0x51069e0.
See the [array drop](../RE-009-abci-spot-sides/README.md) for field
offset +168 and the paired map layout.

* 0x5106a30..0x5106a35 jumps to 0x5869e80..0x586a05b.
* At entry, the array visitor stores the count two. It returns 1
  for a leaf destination and 3 for a wrong child count. It expects
  two outer children. For each side the first outer slot, when absent,
  gets a one-child node. Allocation uses 24 bytes at alignment 8.
  Slot absence is the word 0x8000000000000001.
* Both passes initialize the inner slot if necessary through 0x4d9db00.
  Calls at +0xdf and +0x17b reach the same [map visitor](../RE-009-i3923-abci-root-maps-wave2-115/README.md)
  at 0x4d9e340 with receiver offsets 0 and 32. A status other than
  4 short-circuits. On success the second outer slot receives the
  count through GOT slots 0x64df560 and 0x64df538.

## Comparison and controls

[visit.rs](visit.rs) uses the [list model](../RE-002-node115-elf-root-lists/README.md)
and its group helper twice. The separate wrapper is an inference from
the nested child count. A direct slot loop gave 415 bytes in an early
probe. The grouped model with four units and inline threshold 400
matches 444/475 raw, 439/439 outside fields. Its forwarder matches
2/5 raw and 1/1 outside fields. Two builds agree. The five-byte match
alone has little specificity. Its only PLT32 field must name the
matched array body. The other nine fields are four PLT32 calls and
five GOTPCREL transfers, all four bytes with addend -4. Placement
at the observed destinations reproduces both bodies. Both CFA programs
match and neither frame has an LSDA.

A bit flip at every position fails placement. Only field changes pass
masking. Swapping map methods at each of four sites or jumping to
the lower masked peer 0x2392310 passes masking but fails placement.
That peer earns no credit. Count one compiles to 487 bytes and reversing
the visits gives 486. Both fail the full extent check.

The map constructor and visit wrappers are six-byte boundaries versus
81 and 967 bytes in the target. The upstream u64 methods are stand-ins.
No field contents, complete child implementations, final program link
or gate change are claimed. Next, join the map and array visitors in
one build and compare their child descriptors.

## Reproduce

Linux x86-64 with the repository Python dependencies, locked allocator
build used by [row lists](../RE-009-abci-row-lists/verify.py), Rust
1.95.0, edition 2024, opt-level 3, overflow checks on, PIE, ThinLTO
object emission. No linked probe or captured program runs.

```sh
d=research/work-items/RE-009-abci-side-visitor
rustfmt +1.95.0 --edition 2024 --check "$d/visit.rs"
taskset -c 0-3 python3 -Bu "$d/verify.py" >work/replayvisit82.log
cmp "$d/offline.log" work/replayvisit82.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x5869e80 --stop-address=0x586a05b artifacts/node/115/hl-node
```

Use --write to reproduce the files. On a baseline without these
windows run `bash "$d/register.sh"`, stage the packet and run `make catalogue`.
