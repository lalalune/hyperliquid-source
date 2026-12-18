# RE-012 #3911 | Which formatter handles a failed argument conversion during writer setup?

Transport integration, node #115 Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Repository base c1a84046ff with the [environment](../environment/) comparison.
Addresses are ELF VAs. The dependency hypothesis uses the Rust 1.95.0
sysroot (59807616e1fa2540724bfbac14d7976d7e4a3860) in both linked
report builds. This extends the report through a previously unchecked
vtable dispatch and its formatting dependencies.

## Observed chain

The [directory probe](../directory/) reached from the 0x47718a0 drain
forces the argument cell on a second metadata failure. Its initializer
0x1568de0 still differs in extent. Follow the two recorded iterator
edges through that gap. The conversion error at 0x5caa830 loads the
vtable 0x64c3290 into rcx at +141, puts the value address in rdx and
calls through 0x64df6a0 at +164. In 0x1680c30 the two words go to
rbp-32 and rbp-24. Displacements +35 and +54 select callbacks
0x1687590 and 0x1687260 for the message and error respectively.
The compact template at 0x4304a5 is `c0 02 3a 20 c0 00`.

At 0x1687260 the second word supplies a table pointer. The load at
+7 uses offset 24, then the tail jump at +14 passes the first word.
For this argument the method is 0x5ca8b80. Offset zero instead gives
0x5c74d40, the destructor. The method's +22 field selects 0x64e1f58,
whose relative relocation leads to [0x1686e50,0x1687254). This is a
static binding conditional on formatting the panic arguments. Whether
a panic hook actually requests formatting is unresolved.

| Displacement in 0x1686e50 | Target or slot | Role inferred from the linked symbol and operands |
| --- | --- | --- |
| 89, 892 | 0x64df648 → 0x1687c30 | Advance UTF-8 chunks, sharing the 256-byte width table at 0x46ebe7 with 0x16815e0 |
| 350 | 0x167d1f0 | Escape a character, with a 40-way switch and Unicode lookups at 0x1682bf0 and 0x1681aa0 |
| 793 | 0x64e1f60 → 0x16896f0 | Uppercase hexadecimal byte |
| 849, 859 | 0x478ed8 and 0x64df6f0 → 0x1680500 | Two literal bytes `\x`, flags 0x69000020, width 2 and terminator |
| 948, 1004 | 0x6407f60 and 0x6407f78 | core/src/str/lossy.rs at 139:35 and 132:43 |
| 963, 1024 | 0x64df670 → 0x16806c0 | Slice failure stub |

The message formatter and the directory diagnostic's 0x15ebba0 both
select 0x64df720 → 0x167fa70. This padding routine and 0x167e9d0
reached from the uppercase formatter both use 0x64e1ee0 → 0x1681020
and the same two SIMD constants. Their four-entry alignment switches
occupy separate tables. The comparison checks signed case destinations
as instruction offsets. It compares all 2,359 bytes of eight Unicode
tables at independently resolved references, using the prior
[printability](../../RE-002-node115-unicode-printable-tables/) and
[grapheme](../../RE-002-node115-unicode-tables-source/) section lengths.
These are shared core helpers. The [OS path](../../RE-002-node115-os-path-debug-source/)
and [character escape](../../RE-002-node115-char-escape-source/) results
are separate source-build evidence.

## Comparison and controls

[check.py](check.py) extends the environment replay in memory and
checks the linked symbols against both ELF FDE extents. [records.json](records.json)
retains the paired bytes, raw difference offsets, addends, decoded
targets, CFI, switches, constants and indirect transfers.
[offline.log](offline.log) ends with target VA, linked VA, length,
raw equal, equal outside fields and field count. Only four-byte
PC32, PLT32 and GOTPCREL displacements from the final emitted RELA
are excluded. All 15 FDEs agree outside 53 fields. Three are raw equal
(0x1687260, 0x1680500, 0x1686260). CFI agrees and none has an LSDA.
Exclude 0x1687590 as a normalized twin of 0x15ebba0. That leaves
14 distinct helpers, 7,237/7,433 bytes equal raw and 7,225/7,225
outside 52 fields in the extended graph. No registry credit.

The directory operand reader blocked comparison of nine loads.
For instance Capstone 5.0.7 reports disp_size 2 for
`66 0f 6f 15 9a 72 dd fe` at 0x167eaee. The linked relocation is
four bytes. For this form only the packet now checks the prefix,
opcode, ModRM, instruction length, displacement offset and signed
four-byte value against the decoded operand. Replay retains the old
twin set unless the second message formatter is present.

Swapping the callbacks and selecting the destructor each fail on both
sides. Each rebuilt first and last byte is flipped separately. Changes
inside a field must redirect the operand and changes outside must
surface in the byte comparison. Each native field is also redirected
by one bit. The normalized comparison alone misses those redirects.

## Reproduce

From repository root, Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
binutils 2.42 and rustc 1.95.0, LLVM 22.1.2. Prepare the [directory
prerequisites](../directory/) first. The environment build uses locked
offline libraries, opt-level 3, overflow checks, ThinLTO import limit
140 and factor 0.6, plus the three environment controls. No report
driver or captured executable is run.

~~~sh
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=3
p=research/work-items/RE-012-i3911-writer-drain
sha256sum artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5caa830 --stop-address=0x5caa8fc artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x1680c30 --stop-address=0x1680c82 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x1686e50 --stop-address=0x1687270 artifacts/node/115/hl-node
python3 -B "$p/environment/build.py"
for d in directory environment lossy; do
    python3 -B "$p/$d/check.py" > "work/$d-3911.log"
    diff -u "$p/$d/offline.log" "work/$d-3911.log"
    (cd "$p/$d" && sha256sum -c MANIFEST.sha256)
done
~~~

## Limits

The formatter's output object has dynamic methods at +24 and +32.
Their concrete implementations, panic runtime beyond 0x1680e80,
slice failure runtime, argument initializer, directory tag test,
the earlier split literal and CFI padding, and complete transport and
ELF identity remain open. Next compare the failure runtime through
0x64e1f00 and check whether it reuses the same formatting callbacks.
No acceptance gate change.
