# RE-001 #3906 · Global vote JSON map rows

Foundation. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference 2f79f55dce. Does the largest remaining visitor in this
range use VoteGlobalAction keys with two different voter widths?

## Evidence

The complete FDE is [0x3739a70, 0x3739e3d) in ELF VAs. The reader at
0x405be20 references UniqueKeyState and vts. It calls 0x3c7b1d0 at
0x405c17b and 0x405c412. The latter reader calls this visitor at
0x3c7b402. Each successful insertion copies 304 bytes. The multiplier
at 0x3739ac0 agrees with the growth stride at 0x43bd11c.
The key call at 0x3739b12 leads through 0x4730610 and 0x3fb8680 to
0x468f3a0. At 0x47306a1 the bound is 114. The reference at 0x468f7bb
selects a table at 0x6491fa8. Both builds yield one matching table
with 114 pointer/length pairs. Every R_X86_64_64 referent matches the
corresponding #115 RELATIVE referent, in order, from a through ttt.
The first two slots have the same length but distinct bytes. Comparing
only table bytes before relocation would miss that swap.

The value path at 0x3739b59 reaches 0x4105ad0 through 0x3f4a000.
It names ValueState, vks and hvs. The two paths go via 0x3c89e90 and
0x3ca1ae0 to 0x3754eb0 and 0x374d230. Both call 0x3fd2750.
The value drop at 0x3d86ec0 scales by 32 then 20. This agrees with
the small-row growth strides at 0x43bc5bc and 0x43bc62c.
The probe therefore uses a Hash32 wrapper and CValidator with unit
payloads. These type names and the nested field semantics are inferred.

## Implementation and comparison

The MIT RE-008-alt-oracle-hip3-template records supply the key and
value types. build.sh adds ordering derives to the vote declarations
in the build directory. The local map and validator records support
those derives. The ordering of nested storage alternatives is a model
assumption. The target collector and comparison logic remain unresolved.
The 7- and 16-unit trials produced 925 bytes. Four units reproduced the
full visitor twice. This only establishes a sufficient build context.

One qualified visitor, zero raw-equal bodies. 883/973 bytes agree raw,
873/873 outside 25 four-byte PC32, PLT32 and GOTPCREL displacements
with addend -4. Replay tests the tag comparisons 0x86 and 0x87,
the capacity branch at 0x3739c3e and duplicate branch at 0x3739c95.
It checks the duplicate key literal, memcpy import, unwind PLT,
all field destinations and exception data. Three alternative destructors
and individual one-bit displacement changes pass masking and fail binding.
An opcode flip and shifted start fail comparison. LSDA bytes agree.
CIE/FDE checks exclude the personality slot, CIE reference, initial PC
and LSDA pointer and verify their roles separately.

## Results and limitations

The value seed, row drops and vector drop qualify separately without
credit. The key reader measures 6714/6707, growth 88/100, collector
570/9346, key drops 790/788 and 743/817, and value drop 144/276
compiled/target bytes. No claim of complete variant decoding, recursive
helper identity, allocator, vtable, data or whole-ELF closure. No gate
change. Next check the key reader's nested payload dispatch.
## Reproduce

Linux x86-64, rustc 1.95.0, LLVM 22.1.2, Python 3.12, Capstone 5,
pyelftools and GNU c++filt. Use fresh output directories at repository
root with assertions enabled. Cargo.lock and build.sh pin offline release
settings, ThinLTO, overflow checks, v0 symbols and four codegen units.
Only objects and static target bytes are read. No candidate or capture runs.

```sh
p=research/work-items/RE-001-node115-foundation-json-global-vote-rows
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
for i in 1 2; do bash "$p/build.sh" "work/vote20-$i"; done
python3 -B "$p/replay.py" work/vote20-1 work/vote20-2 >work/vote20-replay.log
cmp "$p/offline.log" work/vote20-replay.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture used replay.py with --write. Registration uses the census.py
command with --register followed by make catalogue.
