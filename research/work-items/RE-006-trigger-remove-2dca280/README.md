# RE-006 #3915 · Wide value removal in four book paths

Orderbook, Linux x86-64 node #115, ELF VAs in `artifacts/node/115/hl-node`.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 8a7eaf99e6 plus this lane's level probes in the same change.
Static only. No progress gate requested.

## Evidence

Each verified parent passes a map at the preceding result +0x20, a key
pointer and an output buffer. Each tests the output against 3. The callers
reference the same l1/src/book/level.rs:32:54 through either 0x642f9c8
or 0x64a3508. The call, map address and result test are reachable from
the parent entry. These are addresses in the input ELF, with no runtime slide.

| Parent + call | Complete removal FDE [start, end) | .eh_frame | Tag test | Unplaced byte differences |
| --- | --- | --- | --- | --- |
| 0x23ce3e0+0xeb5 | [0x2dca280, 0x2dca5d0) | 0x11a58b8 | +0xf01 | 43 |
| 0x23d0600+0xec5 | [0x2dca860, 0x2dcabb0) | 0x11a5960 | +0xeca | 43 |
| 0x58e1400+0xe8 | [0x4dde1c0, 0x4dde448) | 0x12fa878 | +0xed | 34 |
| 0x58e2a80+0xe6 | [0x4ddcae0, 0x4ddcd68) | 0x12fa584 | +0x137 | 34 |

The 848-byte form descends the tree with unsigned comparisons at
+0x55..+0x5e and calls occupied removal at +0xd1. The 648-byte form
calls a separate tree operation at +0x2a. Both compact paths use a
224-byte stride (+0x126 or +0x85), wrap the deque copy and decrement
its length. The tree marker is the high bit alone. The unsigned length
test at +0x21d or +0x16a permits demotion at 31 and excludes 32.
The detached tree is collected after clearing the root and length.
Both the normal path and the second landing pad install the same
19 bytes of stores. Cleanup skips tag 3, adds eight to the row
address for tag 2, and calls the row destructor before resuming.
The entry and both landing pads reach all decoded instructions except
a six-byte alignment NOP at +0x7a in the long form, included in full.

## Implementation and comparison

[verify.py](verify.py) specializes the MIT L1Map probe from the
[level comparison](../RE-006-level-conversion-2343820/README.md).
[row.rs](row.rs) models a 216-byte value with a niche, two owned
buffers and a non-unwinding release. The trigger interpretation is a
hypothesis. The actual variant names, key meaning and unused fields are
unknown. The Rust Result and Option choices are layout stand-ins.
The emptied exclusive tree remains Large across collection, as required
by the explicit invariant in the probe. No recovered Cargo graph claimed.

Two Rust instantiations reproduce four disjoint extents. Repeated builds
agree on the recorded sections and relocations. All 2,992 bytes agree
after placement with no masks. Each body has seven PLT32 fields plus
four or three GOTPCREL fields. The verifier checks symbol roles, original
zero fields, addend -4 and call encodings before applying S+A-P.
Direct addresses come from observed target calls, including distinct
collectors. Twin selection is conditional on these bindings. The external
memcpy GLOB_DAT slot 0x64df508 and _Unwind_Resume PLT stub 0x63f0a50
are checked against the ELF. Their runtime definitions remain open.
The CFI program, exception table bytes and personality binding agree
after resolving the CIE, initial PC and LSDA pointers separately.

The same builds match row release at 0x2e02220 and 0x4dfc9c0 after
both sdallocx operands use slot 0x64df4a0. The two capacities are at
+0x30 and +0x58, scaled by 8 and 32. Binary search, wrap_copy and
occupied removal agree outside their compiler relocation fields.
For these builds the collector is 666 vs 581 bytes,
tree drop 194 vs 273, and separate tree removal 220 vs 453. Their
inner calls, complete allocator linkage, parent identity and wider
data, vtable and ELF closure remain open. Next compare the separate
tree-removal path at 0x51d9190 and 0x51d7d80.

## Additional rust-alloc comparisons

Increasing only the staticlib inline-call-penalty from 50 to 80 keeps
iterator destruction out of line. In this separate build one 581-byte
SpecFromIter section reproduces both in-range demotion collectors.
The verifier takes the unique 581-byte SpecFromIter candidate and
requires all instructions, relocation roles, call sites and exception
tables to agree. No joint-build claim. Two disjoint rust-alloc windows
add 1,162 dependency bytes and zero first-party bytes.

| Caller + instruction | Collector [start, end) | FDE | LSDA | Unplaced differences |
| --- | --- | --- | --- | --- |
| 0x2dca280+0x2b5 | [0x235f3a0, 0x235f5e5) | 0x10fc5d0 | 0x21297c | 52 |
| 0x2dca860+0x2b5 | [0x2373c50, 0x2373e95) | 0x10fe2f4 | 0x213b3c | 55 |

The iterator count at +0x40 is multiplied by 224. The unsigned guard
at +0x2c permits floor(isize::MAX/224). Controls cover zero, one, 31,
32, the limit and one past. Large counts need not be reachable from
these callers. The loop calls dying_next at +0x12a, reads a key and
a 216-byte value from the split node arrays and copies 208 payload
bytes twice through the memcpy pointer loaded at +0x10e. Tag 3 exits
at +0x165. The nine PLT32 and six GOTPCREL fields per collector
are all placed with no masks. The allocator and four direct helper
destinations have foundation windows. This checks their bindings,
with transitive equivalence still open. The multiple unwind paths
use iterator drop at 0x247eff0 and vector cleanup at 0x2301170.
The two collectors above this lane's address limit remain unclaimed.

## Reproduce

Linux x86-64, rustc 1.95.0, Capstone 5.0.7, pyelftools 0.33. From
the repository root, the verifier compiles a PIE rlib then a ThinLTO
staticlib with edition 2024, -O, overflow checks, four codegen units
and LLVM inline-call-penalty 25 then 50. The staticlib is never run.
Changing the second penalty to 25 produces 1,101 and 859 bytes.
[windows.json](windows.json) contains input hashes, unplaced objects,
relocations, frames, bindings and comparisons. [bodies.bin](bodies.bin)
holds placed compiler output in table order. [offline.log](offline.log)
records the two builds and rejection of swapped callees, truncation,
individual field and instruction changes, CFI and LSDA corruption.

```sh
p=research/work-items/RE-006-trigger-remove-2dca280
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --rebuild >work/trigger-rebuild.log
cmp "$p/offline.log" work/trigger-rebuild.log
python3 -B "$p/verify.py" >work/trigger-replay.log
tail -n+2 "$p/offline.log" | cmp - work/trigger-replay.log
```

For regeneration use `python3 -B "$p/verify.py" --write >"$p/offline.log"`,
refresh the manifest, then `python3 -B "$p/verify.py" --register`
and `make catalogue`. Registration uses the existing orderbook registrar.
