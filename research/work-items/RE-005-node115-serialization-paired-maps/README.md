# RE-005 #3929 · How does the greeting decode two signature maps?

Component serialization. Linux x86-64 node #115 only, ELF
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 19662ac30a with the grouped, timeout and QC vote comparisons.
No target execution. No gate change.

## Evidence

The tag-one arm at ELF VA 0x582b560 branches to 0x582b5db. The call
at 0x582b5e6 in the 0x582b520 FDE reaches 0x5ad0aa0. The [stream
packet](../RE-012-node115-stream-protocols/re005-3911-map-rows/) traces
the two 96-byte row counts and the 20-byte key followed by two groups
of four words and a recovery byte. The compiled caller now binds both
map constructors to this path. The [previous comparison](../RE-005-node115-serialization-l1map-validator-decode/)
used a validator layout stand-in and left the 453-byte body one byte short.

| FDE in ELF VAs, exclusive end | Compiled role | Raw equal | Outside RELAs |
| --- | --- | ---: | ---: |
| 0x5ad0aa0..0x5ad0d84 | hash then two maps | 704/740 | 700/700 |
| 0x4dc0330..0x4dc0459 | first map from rows | 273/297 | 269/269 |
| 0x4de6040..0x4de6205 | second map including vector read | 424/453 | 417/417 |
| 0x5b29190..0x5b2923b | first map cleanup, uncredited | 164/171 | 163/163 |

* 0x5ad0abc reads a 32-byte array through 0x5821430. The first vector
  call at 0x5ad0b10 passes 0x542bfd0 to 0x5825bb0. Tag 0x12 selects
  success. The call at 0x5ad0b5f constructs the first map. The second
  call at 0x5ad0b91 reaches 0x4de6040, which passes the same row
  callback to 0x5826110. Both calls bind to the corresponding Rust
  symbols in the same object build.
* Both constructors skip sorting below two elements and use 0x53e6aa0
  through 20. At 21 the first uses slot 0x64e8640 → 0x4f3b0f0 and
  the second 0x64e8668 → 0x4f3b530. Both call 0x5b2d7c0. The two
  independently instantiated dedup functions each equal that entire
  499-byte helper raw. No dedup credit. The swap before removal keeps
  the later value for equal keys.
* The post-dedup length through 64 selects the 0x5801ca0 deque path.
  At 65 the tree paths use different collectors, 0x5166d60 and
  0x51599d0. The second-map error releases the first map. Both its
  tree cleanup and the separate unwind drop use 0x51dda90. The
  deallocation and cleanup panic slots resolve to 0x635de30 and
  0x1680cab. The PLT jump through 0x64ee178 names _Unwind_Resume.
  No vtable dispatch appears in the four measured bodies.

## Implementation and comparison

[pair.rs](pair.rs) uses the QC packet's map algorithm with two nominal
signature types and separate sort consumers in [support.rs](support.rs).
These types model observed specializations. Their names and original
crate ownership are unknown. Hosting both sorts upstream reproduces
the six-byte indirect calls instead of the previous five-byte local
call. Removing the second iterator consumer gives 631 bytes for the
740-byte parent. No byte editing or link placement.

The full parent has one qualifying FDE. Its direct calls distinguish
the chosen constructors from their masked siblings. The first was also
[compared without registration](../RE-008-node115-consensus-identity-batch-25/).
The second has the same unlinked instructions as the [QC specialization](../RE-005-node115-serialization-qc-outlined-votes/)
but is built independently with different row, vector, tree and sort
relocations. No source body is reused to claim another address. The
[ABCI replay map](../RE-009-abci-replay-map/) already owns 0x4dc0330
with identical target and source body hashes. This packet registers only
0x5ad0aa0 and 0x4de6040. No raw-equal
body, three relocation-qualified, none unmatched in this selection.

[records.json](records.json) indexes the unlinked [object sections](bodies.bin)
and lists every differing offset, candidate and four-byte PC32, PLT32
or GOTPCREL field (addend -4). The replay checks 26 fields for the three
constructors and two for the cleanup. It compares four FDEs with the
header, 168 CFA bytes and 88 LSDA bytes under the existing unwind
verifier's terminal padding and CIE personality-pointer rules.

## Reproduce

Linux x86-64, Python 3.12 with Capstone 5 and rustc 1.95.0. Direct
rlib and PIE object builds only, edition 2021 except Wave 5 jem_shim
(2024, one CGU), opt-level 3, overflow checks, v0 mangling, 16 binary
CGUs. The grouped-record packet supplies the fork rlib source.
[Offline output](offline.log) includes two identical builds, a negative
build, six rejected unwind mutations and 36 rejected code mutations
covering every displacement and both boundaries of every FDE.

~~~sh
p=research/work-items/RE-005-node115-serialization-paired-maps
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustc +1.95.0 -Vv
python3 --version
python3 -B "$p/rebuild.py" --controls
python3 -B -m unittest -v tests.test_serialization_paired_maps_115
objdump -d -Mintel --start-address=0x5ad0aa0 --stop-address=0x5ad0d84 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4dc0330 --stop-address=0x4dc0459 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4de6040 --stop-address=0x4de6205 artifacts/node/115/hl-node
~~~

Regenerate with --write --controls and register with --register followed
by make catalogue. The checks leave transitive vector, row, allocator,
sort, iterator and tree implementation identity open. Final placement,
component denominator and whole-ELF identity remain unknown. Next compare
the common callback 0x542bfd0 with its address and limb readers.
