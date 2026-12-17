# RE-005 #3917 finished withdrawal insertion dependency placement

Bridge caller, foundation dependency rust-alloc, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0ec71ae6ef7f1f7f3f80ac24309a3475dc7152df.

## Reproduce

From repository root with rustc 1.95.0, binutils and Python 3

~~~sh
p=research/work-items/RE-005-node115-bridge-request-mutation/finished-insert-placement
python3 -B "$p/replay.py" >/tmp/placement.log
cat "$p/offline.log" "$p/bodies.json" | cmp - /tmp/placement.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Proof of change: bodies.json records three complete rustc function bodies before and after evaluating named relocations. Hex is compiler output. No masks or target byte substitutions.
- Test results: two fresh 16-unit builds reproduced all three placements. Moving any one of 18 references by eight breaks equality. Single byte edits to each of 138 compared data bytes fail. One codegen unit inlines the relevant logic in a 528-byte probe with no distinct insert_mut symbol.
- Runtime logs: offline.log contains exact commands, versions, symbol and frame records, relocations, data, raw bytes and comparison results. No executable runs. The probe uses unmodified sysroot generics under MIT/Apache-2.0. No Cargo graph or link step required.

## Observations

The direct call at ELF VA 0x3ce0d6c lands at 0x4549930. See sibling
finished-ring-growth for complete insertion disassembly, selection, growth
and differential behavior. Each table entry has a target FDE and a compiler
FUNC, section and FDE of the same size. The independent probe takes the
method address and exercises another call site, following the layout
approach in RE-002-node115-wave20-sysroot-mono-census. Extra pushes are
probe context only. The array models stride 48 and alignment eight.

| VA | Equal before placement | Equal after placement |
| --- | --- | --- |
| 0x4549930 | 239/261 | 261/261 |
| 0x455eba0 | 152/164 | 164/164 |
| 0x456f3b0 | 725/758 | 758/758 |

For each ELF relocation the signed displacement is destination minus
four minus field VA. Both PLT32 calls bind directly to the very same
wrap_copy symbol. GOTPCREL uses the slot VA, checked via target dynamic
relocations for grow, grow_one, panic_fmt, memcpy and memmove. PC32 binds
the 19-byte bounds message and 24-byte Location. The latter has an
absolute pointer relocation in the object and a PIE relative relocation
in the target. Both point to identical 94-byte paths plus NUL. The
remaining fields give length 94, line 2431 and column 9. ELF section
tables provide file offsets.

## Controller recommendation and limits

Upgrade node115-w20-sysroot-mono-4549930 in place, keeping its prior
candidate. Use bodies.json bodies[0].placed_hex, offset zero, length 261,
SHA-256 7dacf0e121a3c8bcfa52ab9161f46e87b7770158ca3c266427cddc6d80b71fc1.
The unplaced hash reproduces the existing census. Keep the other two
existing exact records unchanged. Earlier exploratory binary ThinLTO
codegen produced a 260-byte insert_mut with a direct grow call. That
configuration is excluded from the three-body comparison.

No additional area, first-party identity, source type, transitive
allocator, dynamic loader, runtime panic or full gate claim. Next
trace the length-64 conversion at 0x3ce0c74 before tree insertion.
