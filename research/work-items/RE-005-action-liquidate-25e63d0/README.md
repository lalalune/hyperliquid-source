# RE-005 #3912 · LiquidateAction and the shared result check at 0x25e6721

Component action-wire. Sole target Linux x86-64 node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 16a85d64855b62822776ad2b1b53597c9063e0bf. Static only.
Can the isolated asset and cross map pass through the same error exit
in this copy of the indented JSON writer?

## Evidence

ELF VAs. FDE 0xd2c138 covers [0x25e63d0, 0x25e68ab). The dispatch
block at 0x2bcaf23 advances the pointer by eight and supplies Action,
Liquidate, type and liquidate. The call at 0x2bcaf82 uses displacement
+6547 relative to 0x2bc95f0. The compact dispatcher at 0x2bd0ef0
uses the same displacement offset for 0x25e68b0, a distinct 1,755-byte
body calling 0x26101a0. The [prior dispatch census](../RE-005-i3912-action-enum-calls/operands.tsv)
anchors the two sites. Only the first payload is counted here.

Offsets below are relative to 0x25e63d0. The header at +40 passes
LiquidateAction and count 3 to 0x260fcc0. The keys at +116, +251
and +386 go to 0x26077c0. The two address writes at +217 and +352
take 20 bytes from offsets 32 and 52 with 42 bytes of output space.
The second address is computed after loading the serializer at +266.

| First word on valid inputs | Request path |
| --- | --- |
| 0x8000000000000002 | Isolated. +591 advances to payload+8. +627 calls 0x2405f80, which loads a dword at +12 and calls 0x243bf10 at +19. |
| 0x8000000000000001 | Cross. +781 compares the saved word. The equal path writes null at +802. |
| Other | Cross. The branch reaches the map call to 0x24a42d0 at +844. |

The isolated return jumps from +632 to +849, the test immediately
following the map call. A nonzero result goes to the epilogue at
+1054 before the flag write at +858. The observed asset writer clears
eax at +73. This is a retained error check even though this child
returns success. The wrapper and collection names in Rust are inferred.
This does not establish how malformed in-memory variants are handled.

## Implementation and comparison

The MIT [pretty writer](../RE-005-i3912-pretty-liquidate/) for 0x46dae30
supplies the base driver, isolated serde_json 1.0.154 profile, registration
and comparison routines. This build passes a borrowed Asset(u32) to
an outlined serializer. Its decimal writer uses Write::write_fmt so the
optimizer preserves a fallible result. The earlier writer loads the u32
directly. The same zero-cost return assumption would miss the branch
in this copy. No original formatter source or compiler partition is inferred.

The [object](bodies.bin) and [census](census.json) give one complete
relocation-qualified window, zero raw-equal bodies, 1,084/1,243 raw
and 1,063/1,063 fixed bytes. The only masks are 22 PLT32, 18 PC32
and five GOTPCREL fields of width four with addend -4. Linked operands
are resolved separately, including the memcpy import and four indirect
calls. CIE and FDE range/program agree after excluding the CIE distance
and initial PC. Neither side has LSDA. No vtable site was identified.
The checker flips one bit per byte, verifies displacement sensitivity
and rejects a truncated body.

The integer control with itoa has 1,258 bytes including a 15-byte loop
alignment NOP. Disabling loop alignment only in a second negative
control yields 1,243 bytes with one fixed difference at +633. The jump
lands at +858, bypassing the result check. Its asset helper has equal
CFI but differs at +9, +10, +11 and +13. The accepted parent uses
default loop alignment and has a 173-byte asset helper against 122.

Four of twelve distinct helper bodies agree outside relocations
(map, syntax and two panics). The header, key, address, variant start
and end, fragment, reserve and asset writers have unequal extents.
The three ser.rs diagnostic locations differ. Helper LSDA, deeper
calls, linked placement and whole-component identity remain open.
No helper credit or gate change. Next isolate the compact request
writer's asset entry at 0x25a0dc0 and map call at 0x24a41f0.

## Build path control

Fresh dependencies in a second checkout shifted linked addresses in
the compact comparison even with identical unlinked payload bytes.
Both LiquidateAction probes now remap the checkout path when compiling
dependencies and the driver. This change preserves the payload hashes
and keeps the linked checks enabled. The two fresh builds must be
identical, including symbols. Comparison with the saved build allows
only the trailing Rust 17h plus 16 hex digits and E to vary in .text._ZN
relocation names. The full prefix and pattern of distinct instances
must agree. This covers the change in dependency metadata when the
path in RUSTFLAGS changes. All original names are in census.json.
There is no additional byte mask.

## Reproduce

Run at repository root with rustc and cargo 1.95.0, binutils 2.42,
Python 3 and pyelftools 0.33. The locked RE-010 rmp0814 dependencies
are reused across the two independent driver and serde_json builds.
[Offline output](offline.log) includes the build options' inputs,
comparison and focused tests. No captured or compiled ELF was run.

```sh
p=research/work-items/RE-005-action-liquidate-25e63d0
export CARGO_TARGET_DIR="$PWD/work/remap30"
bash "$p/build.sh" work/pretty30c
bash "$p/build.sh" work/pretty30d
python3 -B "$p/census.py" --builds work/pretty30c work/pretty30d
python3 -B "$p/census.py"
python3 -B -m unittest tests.test_action_wire_evm_pretty_115 tests.test_action_wire_enum_calls_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use --write on the two-build command to regenerate both files. Initial
registration uses `python3 -B "$p/register.py"` followed by `make catalogue`.
