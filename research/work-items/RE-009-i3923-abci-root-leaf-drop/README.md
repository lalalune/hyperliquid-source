# RE-009 #3923 — ABCI root leaf writer drop at 0x41d4490

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `8d1ee70a25723b0ca739790c404de92ad37ba16e`. Static evidence only.

## Question and observations

Can stock Rust 1.95.0 emit the buffered writer destructor called by both
root slot drops? The [previous probe](../RE-009-node115-abci-root-node-drop/README.md)
left this open with a 219-byte fat-LTO candidate. ThinLTO with two codegen
units reproduces the full body using the distributed standard library.

All addresses are original ELF VAs, ends exclusive. The calls at
`0x41c710c` and `0x3d955cc` in the slot drops starting at `0x41c70d0` and
`0x3d95590` reach the same function. The first conditional skips the
flush when byte +0x18 is set. A zero buffer length at +0x10 also exits.
The loop marks the writer busy, passes the inner value at +0x20 and
remaining bytes to the update through GOT `0x64df510` → `0x160b3a0`,
and clears the byte on return. The prefix drain uses memmove. The
unwind path calls the guard drop through `0x64df578` → `0x5caa040`.

| FDE | Raw equal | Equal outside relocations | New credit |
| --- | ---: | ---: | ---: |
| 0x41d4490..0x41d45ec | 292/348 | 292/292 | 348 B |
| 0x41c6ff0..0x41c70c1 | 189/209 | 189/189 | 0 B |

Both are relocation-qualified. The error destructor called at `0x41d456e`
already belongs to `node115-w20-unattributed-b-41c6ff0` (rust-core).
The second comparison verifies that callee without duplicating credit.
It includes four allocator calls through `0x64df4a0` → `0x635de30`.
The dynamic custom-error vtable and possible destructors remain open.

## Implementation and comparison

[writer.rs](writer.rs) models the inferred BLAKE3 Write boundary as an
external update returning a mutable reference, with a successful write
of the full input. [leaf.py](leaf.py) substitutes this implementation
into the pinned MIT root-node layout probe, retaining its allocator,
0x798-byte payload assertion and group callers. Taking the error drop
address through a generic accessor keeps a pointer-taking shim in the
writer's codegen unit. Taking its address directly in main instead
produces a 350-byte writer with a tail jump. These are probe choices.
The original source, codegen partition and compiler flags remain unknown.

[compiled.json](compiled.json) records both decoded .eh_frame FDEs,
complete STT_FUNC hashes, raw difference offsets and every relocation of
[bodies.bin](bodies.bin) in function order. Masks are exactly the four-byte
PC32, PLT32 and GOTPCREL fields from the compiler objects (14 and 5).
Every external instruction operand is decoded separately. The verifier
checks target RELATIVE destinations, memmove GLOB_DAT and the unwind PLT
import, and compares the linked probe's message, kind and two panic
Locations including path bytes against the target. WriteZero kind 23 at
`0x64820e0`, bufwriter.rs:211:29 and slice/index.rs:1020:51 agree.

The FDE comparison excludes the CIE distance, initial PC and LSDA pointer
at offsets [4,12) and [17,21). The CIE comparison excludes the personality
reference [19,23). The verifier checks source frame relocation symbols,
reports the target personality slot and compares all remaining frame
bytes and both complete compiler LSDA sections (44 and 16 bytes) directly.
This checks local unwind metadata only. The personality implementation,
transitive helpers, allocator, exact Hasher internals and final link
placement are outside the claim. The link allows unresolved symbols to
inspect constants. Neither the probe nor the capture is run.

## Reproduce

Run at repository root on Linux x86-64 with rustc 1.95.0
(59807616e, LLVM 22.1.2), Python 3.12.3, pyelftools 0.33 and Capstone
5.0.7. No Cargo dependencies. The flags and raw output are in
[offline.log](offline.log). Temporary builds go under work/.

```sh
p=research/work-items/RE-009-i3923-abci-root-leaf-drop
python3 -B "$p/leaf.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Initial registration used `python3 -B "$p/leaf.py" --register` then
`make catalogue`. The independent replay matched both files byte for
byte. Controls reject truncation and two opcode changes per body and
detect every one-bit operand change even when the masks accept it.
No acceptance gate requested. Next, establish which root visitor inputs
feed the buffered payload before finalization.

## Catalogue blocker on the integration base

At `0edb284fa5`, `make catalogue` refused the new ABCI window because the
shared index still pinned the pre-integration digest of
`RE-007-i3916-risk-tier-by-leverage/records.json`. The current record and
`records-before-integration.json` differ only in the Rust symbol suffix.
The ABCI registration helper updates only its own pins. After checking
the upstream manifest and rebuilding that packet twice with its verifier,
the shared index can use its recorded digest `19822783…` in place of
`c6af461c…`. No risk packet, window, or comparison bytes change.

```sh
d=research/work-items/RE-007-i3916-risk-tier-by-leverage
sha256sum -c "$d/MANIFEST.sha256"
python3 -B "$d/verify.py"
```
