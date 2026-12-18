# RE-001 #3914 · Agent maintenance at 0x3be7fc0

Component l1-shared. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 44136e308d and [the deadline probe](../RE-001-agent-defer-3be8210/)
at Git tree e3be2bbf95639bf8d58c65c7608df525a9ece72a.
Can one independent Rust link reproduce both conditional initializations
at 0x3be847a and 0x3be8503 and the landing pads without losing the hash
argument or changing the frame? One complete relocation-qualified FDE.
No gate change.

## Reproduce

From the checkout root, Linux x86-64, rustc 1.95.0 (59807616e),
Python 3.12, pyelftools 0.33, Capstone 5.0.7 and GNU binutils 2.42.

```sh
A=research/work-items/RE-001-agent-drop-3be847a
tmp=$(bash "$A/build.sh")
python3 -B "$A/census.py" "$tmp" >"$tmp/drop.log"
cmp "$A/offline.log" "$tmp/drop.log"
(cd "$A" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3be7fc0 --stop-address=0x3be8654 artifacts/node/115/hl-node
objdump -dr -Mintel --start-address=0x3ccf0 --stop-address=0x3d384 "$tmp/first/release/pending_prune"
```

[build.sh](build.sh) runs the earlier probe with its locked
[allocator dependencies](../RE-001-agent-tree-inserts/allocator.lock).
The two build directories retain each control. All links use ThinLTO,
release optimization 3, overflow checks, two library and 16 binary codegen
units, and emitted relocations. The captured and rebuilt ELFs are read
statically. Pass --write to census.py to regenerate bodies.bin, trees.bin
and census.json. To register, run `python3 -B "$A/register.py"` and
`make catalogue`. The wrapper moves only the census registrar's verified
row into fp-l1-shared. The earlier approval wrapper's single-shard
assumption fails on the current mixed contents of that shard.

## Evidence

All addresses are ELF VAs. The indirect call at 0x2be4149 resolves
through 0x64e7908 to [0x3be7fc0,0x3be8654). The matching Rust symbol
and FDE cover [0x3ccf0,0x3d384). Both builds give identical comparison
records and .text hashes. [Raw counts](offline.log) and
[full records](census.json) preserve the positive and negative results.

| Rust probe | Extent | Raw equal |
|---|---:|---:|
| Explicitly consume both trees through the library | 1,684 | 1,358 |
| Let each tree drop at scope exit | 1,412 | Unequal extent |
| Same scope exit with another iterator consumer linked | 1,684 | 1,571 |

The extra function at 0x3cb70 takes an owned address set and drops its
iterator. Only the harness retains its address. There is no call to it
from maintain. This isolates a code generation effect. The probe does
not establish the original source grouping or compiler choices.

At +0x4ba and +0x543, both images test the root at rsp+0xe0 and
rsp+0xc0 respectively before loading height and length. With a null
root the branches skip six stores, clear ecx and eax and store two
zero tags and zero length at rsp+8, +0x28 and +0x48. A present root
takes the other branch even for zero length. The cursor calls at +0x536
and +0x5b6 reach 0x39094e0, rebuilt at 0x3ab80. The explicit control
uses setne and writes all nine words. The final link also restores
the save at +0x5e4 and all six previously shifted exception references.
Both 96-byte exception tables agree raw. All 15 decoded routes agree.
The CIE and frame instructions including padding agree after resolving
the personality, CIE, code and LSDA references.

## Implementation and comparison

Only the 19 PLT32, 3 PC32 and 9 GOTPCREL four-byte fields in the
linked .rela.text inventory are masked. Every field has the same offset
in both bodies. The checker follows the calls, tests symbol bindings,
resolves GOT slots and checks the two literals and bounds location.
All 1,560 remaining positions agree. It rejects one bit change at
each of 1,684 linked positions, each redirected target field, four
shortened or extended boundaries, each omitted field and 66 additional
edge and extent controls. The earlier maintenance and insertion checks
retain their original conditions for the negative builds.

In this link, 39 distinct helpers and loops cover 25,147 bytes,
23,418 raw equal and 23,375 equal outside 443 fields. Both copies
of 0x43bd550 at 0x32c30 and 0x3d3c0 are checked and counted once.
0x3900d60 is shared by the two comparison sets. The 139-byte drops
at 0x3933940 and 0x3935f50 are included. trees.bin holds the
insertion comparisons indexed by insertions.rows. The new window
covers the parent alone.

## Remaining gaps

The 938-byte cursor bodies at 0x39052e0 and 0x39094e0 agree at only
138 and 142 raw positions respectively. Their separate six-unit
[comparison](../RE-001-agent-cleanup-39052e0/) earns no additional
credit here. Next test whether the two range consumers can restore
both cursor layouts without moving the parent fields. Recursive
allocator and unwind implementations, data and vtable placement,
the whole-component denominator and whole-ELF equivalence remain open.
