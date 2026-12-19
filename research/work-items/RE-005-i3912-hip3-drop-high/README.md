# RE-005 #3912 · Hip3DeployAction cleanup at 0x57aae40

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 8fd44d014f. Can the high decoder copy be tied to the shared
Rust drop section despite the different proxy call at +1462?

## Evidence

The [earlier comparison](../RE-005-i3912-hip3-prices-drop/) found four
equal-length candidates. Here the nine high [RE-010 decoder](../RE-010-alt-action-deserializers/)
records in offline.log each supply four PLT32 references naming the
Hip3DeployAction drop. All 36 E8 sites lead to 0x57aae40. The checker
replays those readers, including their data references, before following
the sites. The start and end below are ELF VAs in .text.

FDE 0x1374824 covers [0x57aae40,0x57ab901). The unsigned comparison
at +20 sends tags above 16 to +789. The table at 0x9317f8 contains 17
signed offsets. Entry 7 reaches +1059 and entries 3 and 14 share +46.
Two branches with operands +855 and +1055 converge on +1272. The tail
branch at operand +1290 goes to 0x5248280. The operand at +1462 goes to
0x57ac0c0, whose 190 bytes match the compiled Hip3StarProxyOperation
drop outside three fields. Its six-way table at 0x931a20 agrees, and
both deallocations go through slot 0x64df4a0 to 0x635de30. This supplies
a type association for that previously registered anonymous drop.

## Implementation and comparison

Two independent builds of the earlier packet's proxy model produce
the same STT_FUNC bytes, object relocations, helper records and unwind.
This model uses an optional wrapped cap, shared price maps and optional
CancelAll assets. The plain cap and cap-only controls retained by the
earlier packet span 2,705 and 2,769 bytes. Their table entry 7 misses.
The earlier proxy without optional assets spans 185 bytes. Only the
two map drop symbols at +2626 and +2735 change from the published
2,753-byte section's referent list. Both wrapped-map helpers now
compare equal outside object fields. The wrapper choices are layout
inferences. Cleanup cannot establish the accepted input values.

The registry reuses the exact unplaced section from 0x3b62c50.
One additional target extent, zero new distinct compiled sections.
2,566/2,753 raw bytes and 2,517/2,517 fixed bytes agree. The only
mask consists of 59 four-byte object fields with addend -4, one PC32
table, 23 PLT32 branches including three unwind resumes, and 35
GOTPCREL fields for sdallocx and panic_in_cleanup. CIE, CFI and 116
LSDA bytes agree. The replay checks the destinations and reconstructs
the displacements as a consistency check. The addresses come from
static target analysis. No independent link placement claim. See
comparison.json for raw differences, object fields, helper bytes,
target hashes, switch and unwind records. Reversing the table,
changing either extent boundary by length, or corrupting fixed bytes
fails. Mutating each displacement separately passes the mask alone
and fails the destination check.

The 20 direct helper sites reach 11 distinct bodies. All 11 pairs
between the earlier and high target copies agree after excluding
external rel32 calls and jumps and RIP-relative addresses. This
Capstone cross-check applies only between target bodies. The
compiled comparisons exclusively use object relocations.
11 sites match the same Rust build. Five have fixed differences
at 0x51e4170, 0x51dcbd0 or 0x52499d0. Four differ in length at
0x51dd330 or 0x5248280. No vtable reference identified in the
parent. No additional helper or twin credit. Nested placements,
unwind of callees, behavior and whole-component identity remain
open. No gate change. Next compare the 938-byte dying_next
specializations with the three compiled tree layouts.

## Reproduce

At the repository root, Linux x86-64, rustc and Cargo 1.95.0,
Python 3.12, Capstone 5.0.7 and pyelftools 0.33. The earlier build
scripts use the locked RE-010 harness offline, 16 codegen units,
ThinLTO, overflow checks and an import instruction limit of 200.
No rebuilt or captured binary is executed.

```sh
r=research/work-items/RE-005-i3912-buffered-actions
p=research/work-items/RE-005-i3912-hip3-prices-drop
d=research/work-items/RE-005-i3912-hip3-drop-high
for i in a b; do
    bash "$r/build.sh" work/hbase72$i work/hd72$i
    bash "$p/build.sh" work/hp72$i work/hd72$i proxy
    python3 -B "$p/proxy.py" work/hp72$i
done
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B "$d/check.py" --build work/hp72a work/hp72b >work/hreplay72.log
diff -u "$d/offline.log" work/hreplay72.log
python3 -B "$d/check.py"
python3 -B "$p/check.py"
python3 -m pytest -q tests/test_alt_action_deserializers_115.py tests/test_wire_high_hip3_mode_115.py tests/test_wire_high_oracle_drop_115.py
```

Use --record with both builds to regenerate and --register to
install via the action-wire shard. Then run make catalogue and
make verify catalogue-check.
