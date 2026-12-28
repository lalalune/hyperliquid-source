# RE-012 #3927 | Boxed startup cleanup at 0x2c85400

Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `2c6e9222e13a505146a91d6c6e06c4d4ebcac4d4`.
Component node-runtime. Offline compilation and static comparison only.

## Result

The 913-byte [first startup variant](../RE-012-node115-node-runtime-p01-probes/)
calls an out-of-line join cleanup at 0x2a98740. The second variant
at 0x2c85400 contains another dispatch at +0x5a. Compiling the outer
future with the [join](../RE-001-foundation-startup-join-2a98740/)
and its [capture](../RE-001-foundation-join-capture-2a9fba0/) available
for inlining reproduces both levels of cancellation in a single body.

[One Rust build](build.sh) yields 1,303 raw equal offsets of 1,504.
All 1,292 bytes outside the 53 four-byte ELF operands agree. Placing
the operands gives full equality on [0x2c85400, 0x2c859e0). The
[object records](compiler.json) and [placements](records.json)
separate compiler output, observed addresses and the linked comparison.
The CIE, CFA instructions, personality, LSDA, range and type references
also agree under the repository's unwind reader.

The registered runtime cleanup at 0x2ca8ff0 calls this body at 0x2ca903d.
The startup poll at 0x2cbbbe0 calls at 0x2cbc0ca and 0x2cbfb72. The
[box destructor](../RE-008-node115-consensus-nested-future-drop-bytes/)
at 0x2c8e900 also calls at 0x2c8e907. Three calls precede a free of
0x1158 bytes, the size asserted by the [model](joined.rs). The last
poll call passes the stack address at +0x6a0. The poll also reaches
both wrappers. Runtime attribution follows the poll, the outer cleanup
and the 913-byte sibling. The box wrapper is registered under consensus.
There is no owner-specific panic location in this function.

## State and data

The switch on byte +0x21 uses 0x60afe0. Its state 4 enters the switch
on byte +0x47 at 0x60aff8. The second state byte is at +0x1f within
the join at +0x28. Offsets in the table below are relative to 0x2c85400.

| State | Outer destination | Join destination |
| --- | --- | --- |
| 0 | +0x26, release captured owners | +0x7c, release captured owners |
| 1, 2 or above 5 | +0x37e, return | +0x2b3, test remaining outer owners |
| 3 | +0xad, nested string or handle | +0x14a, release setup at +0x58 |
| 4 | +0x5a, enter join dispatch | +0x13f, release startup at +0x50 |
| 5 | +0xf6, second string or handle | +0x166, test capture state at +0x3f8 |

Values above 5 use the preceding unsigned branch. The compiler produced
twelve R_X86_64_PC32 cells in one zeroed 48-byte section. Each is
placed with S + A - P using the text base and the address of the
individual cell. Every destination must be a local instruction boundary.
The two LEAs use the same section symbol with addends -4 and 20.
The [result](tables.bin) matches all 48 bytes. For the body, local
PLT32 calls name the exact compiler symbols of the six drops below or
_Unwind_Resume. The remaining calls and jumps use five GOT bindings
with their RELATIVE targets checked. No target bytes enter the Rust build.

| Direct helper in this build | #115 start | Bytes | Equal outside fields |
| --- | --- | ---: | ---: |
| Setup | 0x2c826a0 | 176 | 148 |
| Startup | 0x2ca66b0 | 201 | 169 |
| Box | 0x2ca6e30 | 3,464 | 3,080 |
| Owners | 0x2c821c0 | 137 | 105 |
| Block | 0x2ca0990 | 248 | 200 |
| Join pair | 0x2c9dc80 | 93 | 77 |

All six unwind comparisons agree. These helpers already have windows.
Their 135 relocation fields are excluded from these helper comparisons.
The new registration covers just the outer function and two tables.

## Evidence

Change types: non-ui

The [first build](offline.log) and a separate rebuild agree. Rust 1.95.0,
ThinLTO, 16 codegen units, overflow checks, optimization level 3 and a
no-op linker. The build omits the two address-taking uses of the join
and capture drops. It uses layout stand-ins for resources and suspension
points. Keeping the boolean parameter live through the first suspension
[shifts](shift.json) the two outer flags by one byte. Ten instructions
change, including cleanup on unwind. Tests also change the nested call,
all twelve cells, a GOT binding and the seven exception tables.

The placement addresses are observations. Original types, real poll
behavior, indirect slow paths, helper field identity and whole-program
equivalence remain open. No captured program ran.

```sh
p=research/work-items/RE-012-i3927-nested-startup-drop
python3 -B "$p/verify.py" --rebuild
python3 -B tools/run_tests.py --only test_node_runtime_nested_startup_drop_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
