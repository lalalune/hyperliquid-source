# RE-010 #3917 | Three bridge vote drops share one iterator

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference fd2d2f22f33d883442e8385bbdd5b8c8f538bc91. Static only.

Can one typed build reproduce the deposit and signature cleanups left
open by [entry unwind](../RE-010-i3917-bridge-entry-unwind/) and the
final-vote cleanup reached by [the outer withdrawal collector](../RE-010-i3917-bridge-digest-rows/)?
The previous iterator probe for the final votes emitted a 111-byte
destructor. The target has 1,797 bytes.

## Evidence

These are complete ELF FDE ranges, end exclusive. Offsets are decimal
and point to rel32 fields. The incoming calls are checked in the target.
The three drops each call the last row at +28 and +105. All six object
relocations select the same local definition. All six calls in an
independent shared link reach 0x6530.

| Target VA | Incoming target fields | Linked VA | Raw equal / length | Equal outside fields |
|---|---|---:|---:|---:|
| 0x393a200..0x393a980 | 0x3cc9260 +300,+631 | 0x44a0 | 1884/1920 | 1884/1884 |
| 0x393b100..0x393b805 | 0x4531b70 +131 and 0x4530f10 +154 | 0x3970 | 1761/1797 | 1761/1761 |
| 0x393cba0..0x393d320 | 0x3cceac0 +300,+631 | 0x4c20 | 1884/1920 | 1884/1884 |
| 0x39061a0..0x390654a | all three above | 0x6530 | 906/938 | 906/906 |

Each drop shifts the index by six bits at +128. The two leaf release
sizes in the deposit path are 0x170 and 0xe8 (0x393a2a2 and 0x393a23f).
The final votes retain 0x170 but use 0x10 at 0x393b13f. The signature
path uses 0x488 and 0x328 (0x393cc42 and 0x393cbdf). At 0x393ce69 the
flat allocation size uses a 104-byte multiplier. These differences
distinguish even the two 1,920-byte bodies with identical RELA layouts.

## Implementation and comparison

[roots.rs](roots.rs) uses the MIT [collector types](../RE-010-i3917-bridge-withdrawal-collect/probe.rs)
through WithdrawKey and the repository L1Map. The three 96-byte rows
pair a 32-byte key with two compact maps. The deposit and signature
keys use Payload. The final vote uses Digest. The voter types are
Digest and Address for deposit, Digest and NoVoter for both withdrawals.
The signature value is a 72-byte layout representative. Drop behavior
alone cannot establish the field names or signature representation.

Two extra tuple instantiations share the inner map types. Removing those
roots produces a 111-byte signature destructor with the same compiler
settings. The extra roots supply compilation context only. No assertion
about the original codegen units follows.

[bodies.bin](bodies.bin) contains the four unmodified object functions.
[records.json](records.json) retains linked bytes, object RELA, target
operands, source and target hashes, frame records, exception tables
and the shorter control. Of 6,575 bytes, 6,435 agree raw and all
6,435 outside 35 disjoint zero four-byte fields agree. All addends
are -4. PLT32 covers the six direct calls. GOTPCREL checks sdallocx
at 0x64df4a0 → 0x635de30 and unwrap_failed at 0x64df830 → 0x1680c10.
PC32 selects navigate.rs Locations 600:48 at 0x646ebc0 and 198:39 at
0x646ec38. The checker verifies CIE and FDE pointers, personality
indirection to 0x5cad7b0, CFI modulo trailing zero padding and LSDA
bytes at 0x2d558c, 0x2d55bc, 0x2d56b0 and 0x2d3198.

## Reproduce

Linux x86-64, Python 3.12.3 with pyelftools, GNU binutils 2.42,
rustc 1.95.0 (59807616e, LLVM 22.1.2). From repository root

```sh
p=research/work-items/RE-010-i3917-bridge-vote-drops
mkdir -p work
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/drops.py" >work/vote-drops.log
cmp "$p/offline.log" work/vote-drops.log
objdump -d -Mintel --start-address=0x393cba0 --stop-address=0x393d320 artifacts/node/115/hl-node
```

The script runs the [logged rustc command](offline.log) twice in fresh
directories, followed each time by `ld -shared -o drops.so` with all
emitted objects in filename order. The narrow control adds `--cfg narrow`.
Use `--write` to regenerate the binary and JSON. The checker rejects
truncation, both endpoint edits, each omitted field, changed Locations,
LSDA corruption, swapped equal-size drops, wrong incoming destinations
and edits to each linked call displacement.

## Remaining gaps

Four relocation-qualified bodies, zero raw-equal, zero additional
registry credit. These rust-core and rust-alloc windows already exist.
The shared link leaves external imports unresolved and tests internal
calls only. No captured or probe execution. Outer caller bodies in the
same image, external implementations, other data and vtables, final
placement and the complete bridge denominator remain open. No gate
change. Next join the 0x4531b70 slice cleanup to this typed build and
check the separate flat arm through 0x4590880.
