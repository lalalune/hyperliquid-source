# RE-005 #3912 · Buffered oracle price pairs at 0x5002b10

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Action-wire dependency, source reference 2911f2cf6a with the readers
from RE-005-json-fields-506f7b0. Does the buffered representation of
oraclePxs wrap each side of a price pair separately?

## Observations

All addresses are ELF VAs, with exclusive ends. At 0x519e5e7 the
writer in [0x519e560, 0x519e90f) loads oraclePxs from 0x91e6de. The
call at 0x519e5f9 reaches [0x50a6610, 0x50a67aa). Its call at
0x50a6634 reaches [0x4fe4390, 0x4fe44eb), which calls the collector
[0x5002b10, 0x50031db) at 0x4fe446c.

The collector copies a 72-byte cursor. Tag 2 selects two ranges of
48-byte rows. The other path gets its length from offset 64 and calls
the B-tree iterator at 0x5137a30. The output allocation uses 64-byte
elements. At +0xab the count is shifted right by 58 and at +0xbc
the byte count is checked against 0x7ffffffffffffff8. Zero bytes
use the sentinel 8. The call through r12 at +0x211 allocates space
for a two-element tuple. The same register calls the allocator at
+0x25d and +0x31c for the nested values.

| Element | Inner name and address | Call to 0x4fe6680 | Outer tag store |
|---|---|---|---|
| Key | PerpCoin at 0x459578 | +0x248 | +0x28c |
| Value | DecimalString at 0x928ee8 | +0x307 | +0x34b |

The outer tag is 0x13 with the 11-byte Unvalidated name from 0x91b781
on both paths. Each inner result is checked for tag 0x1c. The tuple
gets tag 0x16 at +0x437. This supports a buffered sequence of pairs
of individually wrapped newtypes. [The Rust projection](main.rs)
models the inner values as strings, with JSON error type. Input
validation rules, domain ranges and other serializers remain unknown.

## Comparison and controls

[Two clean builds](build.sh) produce identical complete function text.
1,594 of 1,739 bytes agree raw and all 1,583 bytes outside compiler
relocations agree. Only the 39 four-byte PC32, PLT32 and GOTPCREL fields
with addend -4 are masked. [The replay](census.py) resolves all three
cross-unit literals and every displacement, including allocator and
cleanup slots. [The log](offline.log) includes 16 equal CFI rows and
the raw-equal 156-byte exception table at 0x389b04 with 24 call sites.
Both length changes and one bit flip at each byte fail.

The build exposes serde's private content module in a scratch copy and
keeps the buffered field profile from RE-005-buffered-fields-50b22c0.
A push of Content in serde instantiates vector growth in that crate.
Omitting that function yields the same size with 248 fixed differences
starting at +459. Compilation boundaries remain hypothetical.

The local 535-byte iterator and 241-byte string wrapper qualify, as do
the error handlers and cleanup functions. Content drops at 0x5b20290
and 0x50f0be0 are checked separately and receive no credit here. Both
growth calls load the same slot 0x64e5f90, which resolves to 0x43bbb80.
The 100-byte target passes alignment 8 and size 64 in r8d and r9d at
+0x26, calls 0x43bd550 at +0x35 and branches on the allocation result.
Failure reaches 0x141e264 through 0x64df498 at +0x5e. The replay checks
all three existing compiled witnesses, including the [placed growth
body](../RE-002-node115-vecdeque-growth-link/). The 64-byte stride
agrees with the allocation bound at +0xab in the collector. It cannot
identify a unique element type.

A scratch serde function reserves and pushes elements of several sizes.
Taking its address in the probe preserves both layout arguments in the
growth code. The specialized control omits that function. The collector
stays byte-identical while grow_one shrinks to 88 bytes and omits both
immediate loads. The extra function models compiler sharing only.
It is outside the proposed wire path.

The two builds with shared growth reproduce the 100-byte grow_one
(94 raw, 92/92 fixed) and its 233-byte finish_grow at 0x43bd550
(217 raw, 217/217 fixed). Both are selected through object relocations
starting at the collector. The two PLT32 or GOTPCREL fields in grow_one
and four GOTPCREL fields in finish_grow are four bytes each with addend
-4. Each destination is checked, including the allocator slots for
rallocx, realloc, mallocx and malloc. The replay rejects a bit flip
at every offset of each helper. Eight and eleven CFI rows agree
respectively, with no LSDA on either side. The census retains the
unlinked helper text separately from the collector. These are existing
foundation windows and add no bytes. Allocator implementations and
the unwind runtime remain open. No vtable dispatch was observed. Remaining gaps include
deeper helper relocations, final layout and the original build context.
One dependency window, no first-party or gate change.

## Reproduce

Linux x86-64, Python 3.12.3, GNU readelf 2.42, rustc 1.95.0 and LLVM
22.1.2. Locked offline RE-010 harness, ThinLTO, checked overflow, 13
dependency and seven final codegen units. No executable is run.

```sh
p=research/work-items/RE-005-oracle-pairs-5002b10
for n in first repeat control specialized; do bash "$p/build.sh" oracle81$n "$n"; done
python3 -B "$p/census.py" work/oracle81{first,repeat,control,specialized} >work/oracle81first/replay
diff -u "$p/offline.log" work/oracle81first/replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
```

Use --write and --register on the census command to regenerate the
[record](census.json) and register the collector. Then run make catalogue.
