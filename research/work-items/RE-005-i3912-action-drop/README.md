# RE-005 #3912 · Action drop at 0x36db930

Component action-wire, Linux x86-64 artifacts/node/115/hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference def114e978 plus RE-005-i3912-action-u8. Can the caller of
the outlined Hip3DeployAction drop reproduce the entire switch?

## Evidence

ELF FDE 0x11f4084 covers [0x36db930, 0x36dbf88). Direct references
at 0x36ac1b0, 0x36dbe51 and 0x36dc92a include one recursive call.
The first qword is reduced by 0x86 with unsigned underflow selecting
0x14, then decremented. The comparison against 89 bounds the table
at 0x79bd44. The 90 signed offsets are internal cleanup dispatch
indices. No wire tag numbering inferred.

Slot 12 enters +296, where the first tree is drained through 0x39094e0.
The second goes to 0x3930d60 on both normal and unwind paths. Slot 16
enters +1117, the validator cleanup. The last optional string capacity
at +0x38 of the input is tested at +1199 with a signed positive branch.
Slot 67 enters +871 and tail-calls 0x36dd220. The companion
RE-005-i3912-hip3-outlined-drop compares that destination separately.

## Implementation and comparison

build.sh copies the MIT Rust payloads under work and retains the
addresses of the specific payload drops seen as outlined edges.
It reuses the price, proxy and child vault wrapper probes. The first
child vault set is **a drop-only layout stand-in**, BTreeMap of
Address to unit, to expose the iterator as in RE-001-tree-cleanup-3937f60.
Do not use the probe for decoding. The corresponding UnvalidatedSet
control gives 1,533 bytes and calls the tree drops out of line. With
the unit map but without retaining the separate CValidatorProfile drop
the probe gives 1,656 bytes. The last optional string has two checks
instead of the signed test. Retaining that profile drop reproduces the
1,624-byte Action body. This is evidence of code generation and layout.
The original module boundaries and field declarations remain unknown.

The two builds reproduce comparison.json and bodies.bin. One new FDE,
1,490/1,624 raw, 1,464/1,464 outside 40 object relocations of width
four with addend -4. The PC32 table agrees throughout. All 19 GOTPCREL
sites use sdallocx or panic_in_cleanup. Of 20 PLT32 edges three reach
unwind resume, eight agree outside helper relocations, four have fixed
differences and five differ in extent. The 2,893 vs 2,753 Hip3 gap is
retained here. CIE, CFI and 56 LSDA bytes agree. No vtable identified.
Reversed slots, truncation and fixed-byte mutations fail. Changing a
masked operand survives. No helper credit, linked identity or gate change.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, rustc and Cargo 1.95.0.
From repository root, use the two fresh locked dependency directories
from RE-005-i3912-action-u8. The probe compiles with ThinLTO, opt-level
3, overflow checks, 16 units and import limit 200. It uses true as
the linker. Neither node nor probe runs.

```sh
p=research/work-items/RE-005-i3912-action-drop
for m in full set profile; do
    bash "$p/build.sh" work/act71-$m work/deps71 "$m"
done
bash "$p/build.sh" work/act71-repeat work/deps71b full
for m in full repeat; do
    python3 -B "$p/check.py" --build work/act71-$m work/act71-set work/act71-profile
done
python3 -B "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Use --write on the first comparison to regenerate, then --register
and make catalogue. Next resolve the 779 vs 788 vote drop at 0x36ddf40.
