# RE-005 #3912 · SetGlobalAction cleanup at 0x21d9280

Component action-wire, Linux x86-64 node #115, ELF virtual addresses.
Target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial probe at 46381636e5, replayed on 4256faeeea. Can the separate price and external-map cleanup
identified in [the earlier decoder study](../RE-002-node115-serde-family-b/)
be reproduced over the complete FDE?

## Evidence

FDE 0x10dc198 covers [0x21d9280, 0x21d93fd). Two readers at 0x2076110
(6293 bytes) and 0x2095900 (6409 bytes) each load all four names
`pxs`, `externalPerpPxs`, `usdtUsdcPx`, `nativePx` and call this entry
four times. [The log](offline.log) gives each instruction and literal VA.
The [recursive Action table](../RE-005-action-hip3-drop-21d9490/)
at 0x5e4dfc selects 0x21db17f for tag 25 alone. That block takes
the address of the payload at +8 and calls the same entry at 0x21db183.
These are bounded caller checks. Neither reader nor parent is credited.

The routine traverses 48-byte rows, testing two words 24 bytes apart
at 0x21d92be and 0x21d92d2. Each signed nonpositive value skips release.
Afterward it scales the vector capacity by 48. The niche at +24 selects
the B-tree at +32 or the ring at +24. On normal return the two last
values (+56 and +80) each have separate tests for the high-bit sentinel
and zero. The exceptional path uses signed tests.

## Implementation and comparison

[Independent Rust probe](driver.rs) with the existing
[serialization types](../../../src/node115-alt-trading-action-serialize/)
and locked [harness](../RE-010-i3912-action-serializers-rmp0814/harness/).
The 104-byte model treats each vector price as an optional DecimalString.
It explicitly drops only allocated strings. Capacity, including allocated
but empty strings, determines release. The private ManuallyDrop wrapper
models the row condition. Its use in the original source is unknown.
The existing SetGlobalAction derived drop compiled alongside it gives
399 bytes and two branches per cell. Both control and candidate are
retained. Layout checks run at compile time.

Two independent release builds agree in [the census](census.json)
and [raw object text](bodies.bin). Only offset 0, length 381, is
registered. 335/381 bytes agree raw and 333/333 outside twelve actual
four-byte RELA fields with addend -4. CIE, CFI and 28 LSDA bytes agree.
Eight GOTPCREL operands select 0x64df4a0 pointing to 0x635de30.
Two PLT32s reach unwind resume at 0x63f0a50. The other two reach
BTreeMap drop 0x2471fd0 and VecDeque drop 0x24fa670. Both qualify
including unwind checks (236/236 and 267/267 fixed). No virtual dispatch
or separate data table in this body. Fixed mutations, truncation and
a masked substitution of the ring for the tree fail the combined checks.

## Independent placement check

The source graph follows object symbols. To predict the twelve operand
values, each reader is disassembled separately. Among its direct call
targets, match the two compiled helper bodies by full FDE length and
fixed bytes. The first reader also calls 0x200cd60, another 248-byte
function which fails the tree comparison. Each reader calls each
matching helper twice. The helpers agree on one allocator slot,
also called indirectly 14 times in each reader. The resume target
is the direct call whose PLT jump uses the ELF JUMP_SLOT for
`_Unwind_Resume` at 0x64ee178.

Both readers give the same four bindings without taking displacements
from the cleanup routine. Applying S + A − P (GOT slot for GOTPCREL,
PLT stub for resume) to the zero compiler fields gives 381/381 equal,
SHA-256 `ddc735d4009004af9ed4b5e3728a9e46b725a31eb7e8033bef46e5d0cbaef901`.
Changing any one binding by one byte breaks equality. The shard keeps
the unplaced object comparison only. This is a local placement check
conditional on the node's addresses.

## Results and limitations

The tree calls 0x2440700 twice. The emitted dying_next has the same
938-byte extent but 770 differing fixed bytes and different CFI.
This is a local negative result, independent of its existing foundation
registration. No helper or twin credit. Allocator internals, linked
relocations and whole-program identity remain open. No gate requested.
Next compare iterator code generation with the existing
[mono-link build](../RE-002-node115-wave20-mono-link/).

## Reproduce

From repository root on Linux x86-64 with Python 3, Capstone 5.0.7,
pyelftools 0.33 and Rust 1.95.0. Fresh output directories, static only.
The build script prints the lock and driver hashes and pins ThinLTO,
16 codegen units, optimization 3 and overflow checks.

```sh
d=research/work-items/RE-005-action-setglobal-drop-21d9280
unset CARGO_TARGET_DIR
for i in a b; do bash "$d/build.sh" work/global75$i; done
python3 -B "$d/census.py" --builds work/global75a work/global75b
python3 -B "$d/census.py" | diff -u "$d/offline.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Use --write with both builds for regeneration. Register with
`python3 -B "$d/register.py"` and run `make catalogue`.
