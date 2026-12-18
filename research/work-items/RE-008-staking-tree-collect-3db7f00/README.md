# RE-008 #3928 · Staking tree conversions and their owning collectors

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base f73892393af63c4d2806f96af501c99263bc4ebb. Static ELF analysis.
The only execution is the authored boundary harness with the system allocator.
No gate requested. Both new windows belong to rust-alloc under staking.

## Question and prior evidence

Can the compiler produce the two missing collector windows **in the same build
as the two matched tree callers**, including the actual call edges? The standalone
probes in RE-008-i3928-staking-ownership-ring-collect and
RE-008-i3928-staking-ownership-lifecycle-collect already establish the ring
movement and allocation bounds. Their probes explicitly export the iterator
consumer. This probe exports tree conversions and follows the rustc-generated
SpecFromIter symbols. It uses the existing MIT RE-008-node115-lifecycle-btreemap-from-vecdeque
bridge and candidate, adding a link row, another stable sort user and a joint
boundary test. Rust sysroot code retains its upstream license.

## Reproduce

From repository root on Linux with Python 3.12.3, pyelftools 0.33 and rustc
1.95.0 (59807616e), run

```sh
p=research/work-items/RE-008-staking-tree-collect-3db7f00
python3 -B "$p/census.py" > work/tree-collect.log
cmp work/tree-collect.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

Use `--write` to regenerate census.json and bodies.bin. The verifier records
exact argv, assembled source digests, raw compiler bytes, placed bytes, slots,
ELF RELA fields, CFI, LSDA sections, peer destinations and rejected builds.
It compiles an edition-2021 rlib and a downstream ThinLTO cdylib with eight
codegen units at opt-level 3 and checked overflow. The linker is disabled
with -Clinker=true. All measurements use full post-ThinLTO object symbols.
Two fresh builds must reproduce the records. The allocator adapter declares
external jemalloc symbols and the objects are never executed. No new manifest
or network dependency. The comparator reuses the ELF, unwind and placement
routines reached through RE-008-staking-row208-3bcbc80/census.py.

## Evidence

ELF VAs, ends exclusive, .text file offsets VA minus 0x1000. Existing
second-write-exits and lifecycle-btreemap-from-vecdeque packets identify
the roots. Replay checks the enclosing FDEs and direct calls.

- Link writer 0x3ce1080 calls 0x3892d40 at 0x3ce126a. Its call at
  0x3892d6c reaches [0x3db11a0,0x3db1462), FDE 0x126b2d4.
- Lifecycle 0x3c3d480 calls 0x387d5c0 at 0x3c3eddf. Its call at
  0x387d5ec reaches [0x3db7f00,0x3db81ce), FDE 0x126bd4c.

| Function | Raw equal bytes | Placed / FDE bytes | Fields | New window |
| --- | ---: | ---: | ---: | --- |
| 0x3db11a0 link collector | 686 | 706 / 706 | 5 | yes |
| 0x3db7f00 lifecycle collector | 698 | 718 / 718 | 5 | yes |
| 0x3892d40 link conversion | 374 | 408 / 408 | 9 | existing |
| 0x387d5c0 lifecycle conversion | 377 | 411 / 411 | 9 | existing |
| 0x43723b0 link insertion sort | 300 | 304 / 304 | 1 | existing |
| 0x436d110 lifecycle insertion sort | 300 | 304 / 304 | 1 | existing |
| 0x3572370 link bulk push | 2501 | 2609 / 2609 | 27 | existing |
| 0x35525a0 lifecycle bulk push | unequal extents | 2822 source / 2084 target | — | no change |

Seven of eight full bodies match after relocation, zero raw-identical.
Only the first two add coverage, 1,424 dependency bytes. Their five fields
are handle_error, malloc, two sdallocx edges and _Unwind_Resume in order.
All use S+A-P with A=-4, binding GOTPCREL to slots, PLT32 to call addresses
and PC32 to data. No other byte is masked. The verifier checks dynamic
imports, relative pointers, three assertion messages and four btree/node.rs
Locations including their file relocations at the link bulk push. CIE/FDE
addresses are resolved separately, instruction streams and LSDA sections
agree, including the two trailing padding bytes on each 14-byte collector
LSDA. No raw unwind address equality claimed.

Every same-size FDE was checked outside compiler fields. Each collector
has one hit. The insertion sort bodies have 3 and 31 hits even with the same
memcmp slot. Caller edges select the reported copies. No peers get credit.

## Inferences, controls and limits

The 41-byte link row uses a 20-byte key and a three-variant value with two
payload alternatives. A plain 21-byte array gives identical collector bytes
but changes offsets 186 and 187 of 0x3892d40, where 0x3892df7 writes 4 to
[rsp+0x74]. This discriminates representations in the caller. It does not
recover the original variant names. The lifecycle value is the previous
28-byte, alignment-four stand-in. With 16 units the callers still match but
the collectors shrink to 463 and 466 bytes. The additional stable sort user
affects partitioning and has no assigned target. Original flags remain unknown.

Each comparison rejects every single byte mutation, each destination shifted
by one and both short and long inputs. bounds.rs checks sorted keys and
last values against independently accumulated positions on both paths,
including empty retained capacity, wrapping, duplicates, 19/20/21 and 63/64/65.
These tests cover the authored conversions only. The lifecycle bulk push,
transitive code including both driftsort bodies, allocator behavior, data and
vtable closure, whole-ELF identity and the component denominator remain open.
Next isolate the inlining difference in the lifecycle bulk push while retaining
both constructor-to-collector edges.
