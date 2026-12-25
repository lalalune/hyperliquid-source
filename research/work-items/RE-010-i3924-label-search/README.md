# RE-010 #3924 · How does the deployer-label check search both storage layouts?

Linux x86-64 node #115, ELF VAs in `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison against reference f797e81e53. New evidence for the
action-dispatch path through the DEX registry. No gate change.

## Evidence

* The [central label setter](../RE-010-i3924-spot-deploy-label/) at
  0x2c55890 calls through 0x64e7d18 at +82. The RELATIVE record selects
  [0x446a8e0](../RE-010-i3920-dex-registry-rebuild-name-collision/).
  Its call at 0x446aa97 reaches the entire FDE [0x37c1a00,0x37c1b51).
  The [seven-component inventory](../RE-001-node115-seven-component-closure/members.tsv)
  records this sole caller and assigns the search to dex-registry.
* RSI addresses the name pointer and byte count. RDI points at the iterator.
  A first word of 2 selects consecutive 104-byte pairs. At 0x37c1a30 the
  cursor meets its end or advances by 104 before the length comparison.
  At 0x37c1a60 the second pair of cursors replaces the first, supporting
  a wrapped ring. The name pointer and count are at row offsets 32 and 40.
* On the other path, 0x37c1b13 calls [0x37c4200,0x37c4428).
  Zero in RAX ends iteration. Otherwise RDX points at the value, with
  pointer and length at +8 and +16. The incoming RDX from 0x446aa8a
  is never read as an argument by this body. The earlier caller probe's
  third scratch pointer is unnecessary for this search.
* Both paths compare lengths before calling through 0x64df9f8 (GLOB_DAT,
  bcmp), at 0x37c1a9d or via R13 at 0x37c1b31. A zero comparison ends
  the search with true. The caller tests AL and checks pending names on
  a miss. The call sites, dynamic records and bytes are in [census.json](census.json).

## Implementation and comparison

[search.rs](search.rs) adapts the MIT iterator in
[identity batch 7](../RE-007-node115-dex-registry-identity-batch-7/harness/src/assoc.rs).
The 20-byte key and 80-byte value are layout representatives, consistent
with the [compact state map](../RE-009-i11359-compact-locus-ftr/).
Only the name is interpreted. A local copy of the borrowed name precedes
`Iterator::any`. The same object supplies the real Rust tree next method.
No node bytes or hand-written instructions enter the build.

| FDE start | ET_REL raw | Outside RELA | rust-lld | Sparse placement |
| --- | ---: | ---: | ---: | ---: |
| 0x37c1a00 | 327/337 | 325/325 | 337/337 | 337/337 |
| 0x37c4200 | 536/552 | 536/536 | 548/552 | 552/552 |

Only the first linked section is registered. The second is the existing
rust-alloc window `node115-rsc-37c4200`. [pair.ld](pair.ld) constrains
both text VAs, two Location sections, the filename and the GOT base.
The direct edge resolves to the actual iterator definition. The second
GOT slot is bcmp. In this small link unwrap_failed occupies the first
slot at 0x64df9f0. Node #115 uses 0x64df830 pointing to 0x1680c10.
This accounts for the four linked differences at tree offsets 0x213,
0x214, 0x222 and 0x223. Neither call opcode is excluded. The sparse
comparison applies all seven four-byte fields with signed addend -4
to original zero operands. No other normalization. Both 24-byte
Locations and the 96-byte navigate.rs path including NUL compare in full.

LLD discards exception frames in this constrained link. Separately the
verifier places the ET_REL frames at the indexed FDE and CIE VAs and
checks all bytes, including the tree personality cell at 0x64efa28 and
16 bytes of exception data at 0x2caca0. The search has no LSDA or vtable.
Imported bcmp behavior, panic and personality bodies, the caller's
construction of the iterator and unconstrained image layout remain open.
The candidate does not identify an original Rust type or compiler flag set.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, pyelftools
0.33 and rustc 1.95.0 (59807616e) with bundled rust-lld. [verify.py](verify.py)
compiles twice with edition 2021, -O, overflow checks, ThinLTO, one
codegen unit and LLVM tail-dup-size=1. Default tail duplication instead
produces 350 bytes. Increasing the value by eight bytes preserves 337
bytes but changes three stride immediates at +62, +136 and +247. Each
build rejects all 889 single-byte changes and seven incorrect destinations.
Rust tests cover empty and wrapped rings, trees through 257 rows, misses,
duplicate names, embedded NUL, case, UTF-8 and the remaining iterator
after a hit. Only the independently compiled tests run. See [offline.log](offline.log).

```sh
p=research/work-items/RE-010-i3924-label-search
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2021 --check "$p/search.rs"
rustc +1.95.0 --edition=2021 -O --test "$p/search.rs" -o work/label-search-tests
work/label-search-tests
python3 -B "$p/verify.py" | cmp - "$p/offline.log"
python3 -B -m unittest tests.test_unwind_comparison_115
make verify catalogue-check
```

Next compare the full 553-byte caller with the same iterator and resolve
the stack lifetime of its temporary lookup result.
