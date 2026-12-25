# RE-005 #3912 — Does the owned UserSetAbstraction writer match?

Component `action-wire`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `95c7e96702`. The static Rust rebuild qualifies over one new
complete FDE after relocation. No gate is requested.

## Observations

The call at ELF VA 0x2bcbf2d in 0x2bcbbf0 follows the Action,
UserSetAbstraction, type and userSetAbstraction literals and an eight-byte
payload adjustment. It enters [0x240dec0, 0x240e2c2), FDE 0xd09eec.
The writer reads four qwords at +24, +16, +8, +0 before calling 0x2631340
at 0x240e003. It passes +61 for the call to 0x2674b80 at 0x240e063 and
uses +40 at 0x240e072. At 0x240e0a9 the immediate 0x72657375 emits
`user` in little-endian order. The indirect call at 0x240e0d9 resolves
via 0x64e4d08 to 0x2eabb50. The dword at +60 precedes the call at
0x240e10a to 0x24596c0. Its low byte selects the abstraction variant.
The final qword at +32 reaches 0x25e9f10 at 0x240e140.

These accesses fit the borrowed packet's U256, chain, H160, abstraction
and u64 nonce types. The owned Vec writer and type names are inferences
from the matched compilation. The second FDE [0x24596c0, 0x2459998),
0xd110b8, agrees over all 680 fixed bytes with 681/728 raw. Its signed
table at 0x5ed130 selects offsets 59, 279, 187, 233, 138. This function
already belongs to RE-005-agent-abstraction-240e970 and receives no new credit.

## Reproduce

Run in the repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
GNU binutils 2.42, Python 3.12.3, pyelftools and the cached locked crates.
Use two fresh directories. Only compiler outputs and static ELF data are read.
No probe or captured executable is run.

```sh
p=research/work-items/RE-005-user-owned-240dec0
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/uo91a
bash "$p/build.sh" work/uo91c
python3 -B "$p/census.py" --builds work/uo91a work/uo91c | diff -u "$p/offline.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
objdump -d -Mintel --start-address=0x240dec0 --stop-address=0x240e2c2 artifacts/node/115/hl-node
python3 -B "$p/register.py"
make catalogue
python3 -B -m unittest tests.test_register_census_delta
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

## Implementation and comparison

The script reuses the MIT driver and scratch-only inline annotations in
RE-005-user-abstraction-240dc20. Driver SHA-256 is
`42b0c30f4362dbfcf024e9c28569336da13e7ddc43201ef238cd855d2453aeff`.
The RE-010-alt-action-deserializers harness lock SHA-256 is
`f9a1bc644d84934a88f5525dfab519d6ab5a1072745a780bbb8b9804c8f06655`.
Both fresh builds reproduce the previous 912-byte negative control. Changing
only LLVM's cold callsite relative frequency to 1 in the final rustc command
retains the inline user key and its two reserve paths. Both builds use
ThinLTO, 16 codegen units, opt-level 3 and overflow checks. This experiment
does not establish the original compiler flags.

The owned arm matches 954/1026 raw bytes and 946/946 fixed bytes. Exactly
20 four-byte object operands are masked, comprising 15 PLT32 direct calls,
four PC32 data references and one GOTPCREL indirect call, all with addend -4.
`bodies.bin` preserves both object slices. `census.json` records object and
target hashes, caller bytes, operand locations, target and linked bindings,
control bytes and unwind data. Both linked extents have the same CIE and CFI
as their targets and no LSDA. Substituting the independently checked
destinations restores all bytes. A bit flip at every byte position either
fails the fixed comparison or changes the decoded destination. Both
one-byte extent changes are rejected.

## Remaining gaps

`offline.log` lists the helper sizes. The string, integer and hex writers
differ. Equal lengths for ChainKind and the reserve routine do not prove
identity. No transitive helper, data placement, vtable, global unwind or
whole-ELF claim follows. Next isolate the owned write_str at 0x25e8bf0,
which measures 532 bytes against 650 in this build.
