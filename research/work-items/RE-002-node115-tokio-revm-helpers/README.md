# RE-002 #3929 · REVM account and memory range helpers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Native FDE start | revm-interpreter 41.0.0 helper | Raw equal | Open fields | Same-size FDEs |
| --- | --- | --- | --- | --- |
| 0x2991160 | host::load_account | 283/295 | 3 | 139 |
| 0x29998f0 | contract::call_helpers::get_memory_input_and_out_ranges | 509/525 | 4 | 62 |

Both [compiler sections](bodies.bin) come from unmodified ThinLTO
objects of the [boxed host probe](../RE-002-node115-tokio-revm-keccak/table.rs).
Each uniquely matches one FDE outside its relocation fields.
All 792 literal bytes agree. All 28 relocation bytes differ.
The [comparisons](records.json) retain every raw difference.
No target operand enters either compiler input. Neither function is
byte exact.

## Independent table and edge checks

The [checker](compare.py) locates five 256-entry REVM tables through
64 matching PUSH, DUP and SWAP bodies. It verifies four source
positions per table, the compiler call relocations and the first
direct call in every corresponding native opcode handler.

The BALANCE, EXTCODESIZE, EXTCODECOPY and EXTCODEHASH handlers
at table 0x6441f00 all call 0x2991160. The same slots in the other
four tables call distinct functions of 374, 374, 374 and 639 bytes.
Of the 20 handler comparisons, 15 match outside relocations. All
five EXTCODECOPY functions have different extents from the compiler
output. The two constants tested by the account helper are the halves
of Keccak-256 of the empty input. The probe uses EmptyDB. Its
JournalInner::load_account_optional is 234 bytes against 296 at
0x2971760. Neither the journal body nor its call displacement is resolved.

The CALL, CALLCODE, DELEGATECALL and STATICCALL handlers at
0x6441210 and 0x6441f00 all call 0x29998f0. The remaining three
tables lead to two 509-byte helpers. The borrowed and pinned host
controls emit that shorter body. The boxed host emits the 525-byte
body with a source record for
`revm-interpreter/src/instructions/contract/call_helpers.rs` at
line 50, column 16. Both calls to resize_memory_cold use slot
0x64e6de0. Its function at 0x45244c0 agrees in 378/414 raw bytes.
All 20 CALL-family handlers have unequal extents. Only the two
named helper functions enter this packet's coverage.

Both tested keccak-asm and sha3-asm pairs, 0.1.8 and 0.1.9, produce
identical helper bytes and relocation layouts. The exact version,
host type and original instantiation remain open. The [offline
checks](offline.log) reject 792 one-bit literal mutations, seven
omitted fields and two shifted comparisons.

## Offline reproduction

Use the [existing build inputs and licensed sources](../RE-002-node115-tokio-revm-keccak/README.md)
with Cargo and rustc 1.95.0, cc, GNU ld and readelf, Python 3.12+,
pyelftools 0.33 and Capstone 5.0.7. Set `c` to the directory of
eight pinned archives. The existing KECCAK256 packet is pinned in
full. Neither ELF is executed.

```bash
set -eu
p=research/work-items/RE-002-node115-tokio-revm-helpers
q=research/work-items/RE-002-node115-tokio-revm-keccak
b=$(mktemp -d "$PWD/work/revm-helpers.XXXXXXXX")
for k in first second; do
  python3 -B "$q/build.py" --archives "$c" --target-dir "$b/$k"
  python3 -B "$p/compare.py" --target-dir "$b/$k"
done
diff -qr "$b/first" "$b/second"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The paired replay uses both retained clean build roots.
The checker compares the stable records by default. Add
`--strict-local` to require the original [build hashes](local.json).
