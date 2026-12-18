# RE-001 #3906 · Two 56-byte L1Map row readers

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference e3a5aed7f52e31405c15fd34a23f2b8d666f4dcc. Static analysis.
Two relocation-qualified sequence visitors. No gate change.

## Observations

Direct calls in the FDE at ELF VA 0x3366c00 reach two complete .text
FDEs. Each has a separate rustc STT_FUNC. Ends are exclusive.

| Call | Visitor range | Input model | Raw equal | Equal outside fields | LSDA bytes |
|---|---|---|---:|---:|---:|
| 0x33670f8 | 0x3780030..0x37802f7 | copied byte iterator | 665/711 | 663/663 | 36 |
| 0x3366de3 | 0x378eb40..0x378ee24 | MessagePack ReadRefReader | 702/740 | 700/700 | 20 |

Both cap the row hint at 0x4924 (floor of 1 MiB divided by 56).
At 0x378014f and 0x378ec26 they test byte 52 of the decoded pair
against 2. The store at 0x378ebe4 writes this byte separately, followed
by three trailing bytes. Both call 0x3cbf7f0, where 0x3cbf839..0x3cbf866
checks the first 16 and next four bytes of adjacent rows. Both refer to
`duplicate key` at 0x79dce8 and call 0x30466c0 on builder failure.

The tuple decoder at 0x32ca1e0 passes a length of 20 at 0x32ca3b2,
calls 0x32e36c0 at 0x32ca3d6 and calls 0x313f840 at 0x32ca6c9.
The latter is the existing EvmUserState reader comparison
`node115-fp-elf-rmp-struct-reader-313f840` in
[RE-002](../RE-002-node115-elf-rmp-struct-readers/types/src/list.rs).
The first 28 payload bytes and a byte at payload offset 28 are
loaded separately after the call. The [log](offline.log) includes
both tuple call instructions.

## Inference and controls

[rows.rs](rows.rs) models an ordered hexadecimal key and a value at +24
with a bool at +28. It reuses the repository P06 L1Map visitor, vendored
dependencies and locked harness. The value field names follow the RE-002
model. A three-word layout stands in for nested time. The visitor matches
do not establish the inner time encoding, key parser or original type names.
Synthetic tests exercise empty, single, 64 and 65 rows, truncation, a
nonadjacent duplicate with alternate hex prefix and malformed keys.

[census.json](census.json) records the hashes, symbols, operands and helper
results for the two clean builds. [bodies.bin](bodies.bin) contains just
their unlinked compiler output. The 22 disjoint four-byte PC32, PLT32 and
GOTPCREL fields have addend -4. Each target displacement and applicable
GOT resolution is checked. The overflow Location agrees on serde_core,
src/de/value.rs and line 1096 column 17. Build path prefixes and lengths
differ. FDE comparison excludes CIE delta, initial PC and LSDA pointer.
CFI and exception table bytes agree. One-bit mutations at every offset,
including operands, and one-byte truncations and extensions fail.

The actual object references lead to uncredited matches outside relocation
fields for tuple visit_u8 at 0x380d270 (98/98), growth at 0x43bbe90 (92/92)
and Error::custom at 0x30466c0 (106/106). Shared helpers count once here.
The tuple decoder and constructor have unequal extents, respectively
3317 vs 3457 and 444 vs 441 bytes. Nested calls and vtables, allocator,
panic and unwind implementations, CIE/personality, linked addresses and
whole-program behavior remain open. No vtable operand occurs directly in
the two visitors. Next compare the tuple decoder with the nested time
and hex visitors used by the reader at 0x313f840.

## Reproduce

Run from the repository root on Linux x86-64 with rustc 1.95.0, Python
3.12.3, pyelftools 0.33 and GNU binutils 2.42. Use fresh work directories.
The P06 profile uses ThinLTO, opt-level 3 and overflow checks. build.sh
sets 16 codegen units for p06rows and disables final linking. Only the
independent synthetic tests run. Use --write on census.py to regenerate.

```sh
d=research/work-items/RE-001-map-evm-state-378eb40
bash "$d/build.sh" i14one
bash "$d/build.sh" i14two
python3 -B "$d/census.py" work/i14one work/i14two
cargo +1.95.0 test --offline --locked --manifest-path work/i14one/harness/Cargo.toml -p p06rows -j4 --target-dir work/i14test
(cd "$d" && sha256sum -c MANIFEST.sha256)
for va in 3780030:37802f7 378eb40:378ee24 32ca1e0:32caf61 3cbf7f0:3cbf9a9; do
  objdump -d -Mintel --start-address=0x${va%:*} --stop-address=0x${va#*:} artifacts/node/115/hl-node
done
python3 -B "$d/register.py"
make catalogue
```
