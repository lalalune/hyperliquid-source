# RE-005 #3929 · First greeting maps and heartbeat validator stakes

Component serialization, following the [codec inventory](../RE-005-node115-serialization-codec-closure/inventory.tsv).
Linux x86-64 node #115 only, ELF virtual addresses in
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference ac7d0d2e90, including the [other paired map build](../RE-005-node115-serialization-paired-maps/).
Static analysis and Rust object compilation only. No gate change.

Registration excludes 0x2dafd30. At 6c7e8e3fb0 the ABCI exact copy
node115-xcopy-2dafd30 covers that entire FDE from 0x4dc0330. The
independent comparison below is retained without additional credit.

## Evidence

Which map specializations belong to the first greeting and to the optional
validator stakes field? Each row covers a complete .eh_frame FDE checked
against the header. Ends are exclusive.

| ELF VA | Role | Raw equal | Equal outside RELAs |
| --- | --- | ---: | ---: |
| 0x27392f0..0x273956a | hash and two maps | 598/634 | 594/594 |
| 0x2dafd30..0x2dafe59 | first map from rows | 269/297 | 269/269 |
| 0x2dd25f0..0x2dd27b5 | second map decoder | 417/453 | 417/417 |
| 0x2707930..0x2707a91 | validator stakes map then set | 327/353 | 325/325 |
| 0x2dd27c0..0x2dd297d | address and u64 map decoder | 409/445 | 409/409 |

* The [ABCI hash packet](../RE-005-node115-bincode-fork-codec/abci-hash/)
  identifies the greeting branch. At 0x2ce1f2a it calls 0x27392f0.
  Following the 32-byte read at 0x2739307, 0x273935b passes 0x24e80f0
  to 0x232c5f0. The first constructor call at 0x27393a7 reaches
  0x2dafd30. The second at 0x27393d7 reaches 0x2dd25f0, which passes
  0x2455370 to 0x232be90. Both row callbacks read via 0x2cd7d20 and
  0x2cd7830. The 96-byte rows have the same key and value layout.
* The [heartbeat packet](../RE-005-ser-a-heartbeat/) traces the
  ValidatorStakes diagnostic at 0x5eb108. Its present branch calls
  0x2707930 at 0x2cf0540. The map call at 0x2707945 reaches 0x2dd27c0,
  passing 0x29356c0 to 0x232d520. That callback reads the address
  at 0x29356d3 and a u64 via 0x2cd7ac0 at 0x293570a. Only map success
  reaches the set reader 0x232b4e0 at 0x27079a7. A failed set read
  releases the map. The tree cleanup call at 0x2707a4b and the unwind
  drop at 0x2777090 agree on 0x2474d20. For the greeting the corresponding
  drop at 0x2784410 uses 0x2478910.
* In all three constructors the vector success tag is 18. Below two
  rows there is no sort. Through 20 rows the short sorts are 0x26c75f0
  and 0x26c6ef0. At 21 the two signature variants use GOT slots
  0x64e8640 and 0x64e8668, the stake variant 0x64e8670. The three
  compiled stable sorts feed deduplication by 20-byte key with a swap
  retaining the last value. The two 499-byte dedup bodies equal
  0x2318520 raw and the 312-byte one equals 0x2318720 raw. After
  deduplication, 64 entries still take the deque path, 65 select a
  tree. The tree collectors are 0x23abf60, 0x23b6cc0 and 0x239f350.

## Implementation and comparison

[maps.rs](maps.rs) adds the 32-byte row specialization and the map/set
decoder. It compiles the earlier pair.rs as a module with one iterator
consumer. [support.rs](support.rs) hosts the third sort alongside the
two earlier ones. Retaining the Weights decoder address preserves its
return pointer. Without that use the exploratory body was 442 bytes.
Twelve CGUs keep the two signature callback symbols distinct. A
comparison setting of -Cllvm-args=-import-instr-limit=70 reproduces the
unwind stack slots. The default limit gives 631 and 351 bytes for the
two parents, using rsp+0x60 and rsp in the landing pads instead of
rsp+0xa0 and rsp+0x70. This is a probe setting. The original build
partition and flags remain unknown.

[records.json](records.json) indexes the [unlinked sections](bodies.bin)
and records differing offsets, every symbol, destination and mask.
Only four-byte PC32, PLT32 and GOTPCREL operands with addend -4 are
excluded. No placement. The verifier checks the unlinked opcodes and
fields, resolves every target displacement, checks relative slots and
the unwind PLT symbol, and links the parents to their compiled children.
There is no vtable call in these windows. Two FDEs match the first
constructor under masks and three match the second. Resolving the
operands leaves one each. Their instruction bytes also occur in the
other paired-map build. This packet uses distinct compiled sections
with their own symbol references and a different, unique caller.
No instruction-only twin, drop or dedup window is added.

The five selected FDEs give 0 raw-equal, 5 relocation-qualified,
0 unmatched, 2020/2182 raw bytes and 2014/2014 outside 42 fields.
Two uncredited drop comparisons add 82 bytes for unwind checks only.
Seven CFA programs and five LSDAs agree under the existing verifier's
terminal padding and personality relocation rules. Controls reject
both boundary mutations per body, all 46 operand mutations including
the two drops, and six unwind corruptions.

## Reproduce

Linux x86-64, Python 3.12, Capstone 5, rustc 1.95.0. Direct rlib and
PIE object compilation, opt-level 3, overflow checks, v0 mangling,
edition 2021 except the Wave 5 jem_shim (2024, one CGU). No Cargo
resolution. [Offline output](offline.log) includes the two-build check.

~~~sh
p=research/work-items/RE-005-node115-serialization-greeting-maps
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustc +1.95.0 -Vv
python3 --version
python3 -c 'import capstone; print(capstone.__version__)'
python3 -B "$p/rebuild.py" --controls
python3 -B -m unittest -v tests.test_serialization_greeting_maps_115
objdump -d -Mintel --start-address=0x27392f0 --stop-address=0x273956a artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2dafd30 --stop-address=0x2dafe59 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2dd25f0 --stop-address=0x2dd297d artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2707930 --stop-address=0x2707a91 artifacts/node/115/hl-node
~~~

## Limitations

The Rust types model the layouts. Original definitions, value units,
and precise source ownership remain inferred. The inventory allocates
these decoder instances to serialization. The stakes type belongs to
the consensus wire format. Row, vector, set and scalar readers, long
sorts, tree internals, deque shrink and allocator calls are boundaries
of this comparison. Target destinations do not establish equality of
their full implementations. No whole-ELF or runtime claim. Next check
the two independent optional fields in 0x2cf04a0 and their cleanup.
