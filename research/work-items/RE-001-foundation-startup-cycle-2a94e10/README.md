# RE-001 #3906 · Startup cycle cleanup at 0x2a94e10

Foundation allocation, rust-core dependency. Linux x86-64 node #115
artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f1027c6834 with the [startup join model](../RE-001-foundation-startup-join-2a98740/).
ELF virtual addresses. Static analysis only. No gate change.

## Evidence

Does the 4 KiB region under the startup branch contain a nested
future that owns the vector through all three suspended states?
At 0x2ac2076 the caller tests +0x10b8 against 3. At 0x2ac207f
it passes +0xb8, calling this drop at 0x2ac2086. The difference
is 4,096 bytes. Poll 0x2af45f0 also calls at 0x2af4d3e, 0x2af6057
and 0x2af618e. The checker decodes from the parent FDE starts.

The complete FDE is [0x2a94e10, 0x2a9500b). It reads state +0x58.
The following paths reach the common capacity test at 0x2a94f7d.
The pointer at +8 and capacity at +0 supply a sized deallocation
with a four-byte stride. The unwind path repeats that test at
0x2a94feb. Other outer states skip the vector.

| State | Nested state bytes | Released values |
| --- | --- | --- |
| 3 | +0x7d, +0xff8, +0xff2 | Stream at +0x88 or one of +0x98, +0x580 and +0xa80 |
| 4 | +0xe00, +0xdf8, +0xdf0, +0xdea | One of +0xb8, +0x518 and +0x950 |
| 5 | +0xf0, +0xe8 | Clock tag at +0x78, owner at +0x80 and timer at +0x88 |

The first two states choose between initial and suspended fields.
The calls at 0x2a94f22 and 0x2a94f4e each serve two different
offsets. The two later calls at 0x2a94f5c and 0x2a94f71 clear
flags +0xff1 and +0xde9 on return and on unwind. The last state
reuses the clock and timer layout of the 283-byte startup wait.

## Implementation and comparison

cycle.rs uses three awaits, retaining a Vec of u32 and eight words
across them. The first child awaits an exchange and a stream. The
second models four nested futures, following the d113 layout experiment
in [the node runtime packet](../RE-012-node115-node-runtime-p01-probes/).
The timer uses the existing startup probe. The outer future size is
checked at compile time. Opaque leaves only model drop calls that can
unwind. Their names, exact sizes, payloads and original types remain
inferences. This does not reconstruct the poll logic.

Two fresh builds produced the same 507-byte symbol. Of 507 bytes,
465 are raw equal and 455/455 agree outside thirteen four-byte
relocations with addend -4. No full raw match. The seven PLT32 fields
at +254, +275, +304, +319, +333, +354 and +444 name drop calls.
The eighth at +503 resolves to unwind resume. The five GOTPCREL fields
at +92, +292, +392, +452 and +495 check the two shared owners, sized
deallocation and panic cleanup. See offline.log for destinations and
census.json for raw differences and the 72-byte matching exception
table at 0x256454. FDE 0x117085c and its CIE match apart from the CIE
reference, initial PC, LSDA and personality fields.

Among 15 same-length FDEs starting in [0x28182e0, 0x372eed0), only
this window qualifies. All 507 low-bit mutations, thirteen same-kind
redirections, both extent errors and the one-byte shift fail.
Increasing the Exchange payload from 156 to 157 words while removing
a trailing word and reducing the saved copy by one word preserves
the 4 KiB frame and 507-byte destructor. It changes stable bytes
236, 237 and 329. Thus length alone would accept a different layout.

## Reproduce

From repository root, Linux x86-64 with Python 3.12.3, pyelftools
0.33, Capstone 5.0.7 and rustc 1.95.0 (59807616e). The script
builds the same rlibs as the startup join packet, with opt-level 3,
checked overflow, 16 final codegen units, ThinLTO and a no-op linker.
Use fresh directories. No probe or captured binary is run.

~~~sh
p=research/work-items/RE-001-foundation-startup-cycle-2a94e10
bash "$p/build.sh" work/cycle-a
bash "$p/build.sh" work/cycle-b
python3 "$p/verify.py" work/cycle-{a,b} >work/cycle.log
cmp "$p/offline.log" work/cycle.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
~~~

Initial generation adds --write to verify.py and uses --register
with census.py followed by make catalogue. No credit for callee
bodies, dynamic table placement, other data, vtables or full ELF
identity. Next resolve the map iterator 0x24415c0 called in the
parent at 0x2ac2166 and its effect on the parent's drop layout.
