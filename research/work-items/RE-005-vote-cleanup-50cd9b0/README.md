# RE-005 #3912 · ValidatorL1Vote cleanup at 0x50cd9b0 and 0x50d0cc0

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF VAs. Source reference 441d5568df.
**Unmatched**. Two complete target FDEs differ from their respective builds.
The borrowed writer [0x50cd9b0, 0x50cee08) measures 5208 versus 5190
bytes and the owned writer [0x50d0cc0, 0x50d209d) measures 5085 versus
5067 bytes. No window, aligned-byte credit, twin or gate change.

## Finding

The [earlier harness](../RE-010-i3912-validator-l1-vote-rmp-bytes/) inlined
the token writer. Outlining that call in a four-unit build with a distinct
D string and retaining all three tagged writer signatures eliminates the
extra inline body. The remaining instruction changes in each function
are the register holding the absence marker and two tests on the map
buffer. This narrows the next compiler experiment to the drop of
`MaybeUnknownLengthCompound` on an entry failure and on unwind.

The dispatch call at 0x4d85e1a reaches this function. The borrowed jump tables
contain offsets 76, 930, 516, 719, 305, 1141, 1172 relative to their
respective functions (D Q C P G O E). At +121 the target forms
0x8000000000000000 in r15 from r13 minus four and stores it at rsp+168
and rsp+176. The build uses rax. Both store 2 at rsp+184. Entry calls
at +191 and +236 reach 0x530fee0 and 0x530a300. Their sentinel paths
load the writer at map+40 and call 0x57cf860 for each string, retesting
map+0 between calls. Both also contain a buffered path that updates
map+32. The saved bytes cover these two entry FDEs, without claiming
their callees preserve the marker in all cases.

On the ordinary error path (+1267) and landing path (+4960) the target
compares rsi against r15, skips if equal, tests rsi against zero and
skips if equal. Both branches of each pair reach one join (+4366 or
+5188). At +1267 and +4951 the build uses one signed test and skips
for nonpositive values. Each replacement saves nine bytes. On the
inferred domain of Vec capacities 0 through 2^63-1 plus the absence
marker, both predicates select deallocation exactly for positive
capacities. Values above the marker distinguish the predicates. These
are arithmetic controls, with no evidence that such values reach D.
The node's own source type and optimizer decisions remain unknown.

The owned call at 0x4d8879a reaches 0x50d0cc0. The same variants
start at +76, +921, +505, +709, +293, +1133, +1164 in both owned tables.
The target uses r13 for the marker at +108. Its tests at +1260 and
+4837 join at +4380 and +5065 respectively. The owned entry calls
at +179 and +224 reach 0x530dca0 and 0x5308f90. Their direct and
buffered arms all call 0x57cf5d0. The borrowed helpers use 0x57cf5d0
only on the buffered arms. This distinction prevents treating the
same-sized entry helpers as interchangeable.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, Capstone
5.0.7, pyelftools 0.33 and rustc 1.95.0. Static only. Use fresh output
directories. The final command rechecks the retained comparison without
a compiler.

```sh
p=research/work-items/RE-005-vote-cleanup-50cd9b0
bash "$p/build.sh" work/both147a
bash "$p/build.sh" work/both147b
python3 -B "$p/check.py" --builds work/both147a work/both147b
python3 -B "$p/check.py" | diff -u "$p/offline.log" -
```

The probe uses the RE-010 alt-action shared binary, separate-unit and
l1-vote-text, the RE-010 rmp 0.8.14 lock and the length-closure variant
from the [borrowed writer probe](../RE-005-vote-rmp-borrowed-51176c0/).
The build script sets the exact options and records all scratch edits.
VoteToken emits the Unvalidated newtype name. Its no-inline attribute
and the retained generic function pointers are code generation probes.
They do not identify the target crate graph.

## Evidence and limits

For each writer the two objects have identical function bytes ([object.bin](object.bin)).
[linked.bin](linked.bin) stores the two complete linked bodies in order.
Borrowed copies differ at 315 bytes within 118 four-byte RELA fields.
The corresponding owned files use the owned- prefix. Here 312 bytes
differ within 117 fields. Each
linked body agrees with the object elsewhere. In [comparison.json](comparison.json)
each reference lists build offset, target offset, x86-64 relocation type,
object symbol, target destination, build destination and any literal.
Addends are -4. Type 9 destinations are GOT slots. The helpers map
uses resolved target VA as key, then build VA, both FDE sizes and both
hashes. The PLT resume stub is checked separately. Link placement, symbol
hashes and helper compilation vary across builds. The replay compares
the object bytes, branch map, relocation sites, call names before Rust
hashes, target destinations, literals, exception table and CFI program.
Use `--write` with both builds to refresh the path-sensitive records.

The diagnostic maps build offsets from +1276 and +4960 forward by
nine bytes each, cumulatively. Owned thresholds are +1269 and +4837. This checks control flow only. The code
checks 91 borrowed and 87 owned direct jumps against instruction boundaries, all seven
table entries, 25 literals and 59 LSDA call-site rows per writer including landing
pads and actions. FDE programs differ at advance operands +177 and +400,
or +172 and +387 for owned, each nine greater on target. The complete FDEs and 364-byte LSDAs are
retained. Five corruption checks cover both predicates, the marker
register, map count and a trailing byte. [offline.log](offline.log)
includes boundary cases.

No general equivalence follows. The compiled token writer is 20 bytes
against 253 at 0x50ba9f0. Entry helpers are 188 and 190 against 222
and 224 for borrowed, 168 and 170 against 222 and 224 for owned. Other differences include tuple/struct writers, map end,
allocator and growth code. Equal sizes alone establish no helper
identity. Global data placement, personality and imported bindings,
indirect targets, vtables and whole-ELF identity remain open.

## Which map drops do the vote serializers call?

The RE-010 generic records for 0x50ef840 and 0x50ef910 did not establish
a caller. Following the direct calls from both target serializers and
their linked builds exposes why a symbol lookup is insufficient here.
Run after the two builds above, from the repository root.

```sh
python3 -B "$p/drops.py" work/both147a work/both147b | diff -u "$p/drops.log" -
```

[drops.log](drops.log) lists all 14 ELF call VAs. Each serializer has five
edges to the tuple cleanup [0x50ef840, 0x50ef90c) and two to the struct
cleanup [0x50ef910, 0x50ef9f0). These destroy buffered Content values
at stride 64 or at offset 16 with stride 80 respectively. Both load
the optional map buffer capacity from +24. Negating it and skipping on
overflow or clear carry excludes the high-bit marker and zero. The
directly reached builds use a signed nonpositive test instead, with
the same boundary distinction as the D arm. Register selection and
alignment padding change. Both versions resume the loop at +64.

The [RE-010 objects](../RE-010-alt-action-serializers/) give 178/204
and 198/224 raw equal bytes and 176/176 and 196/196 outside their
seven four-byte RELA fields. The first GOT displacement is at +36.
The actual linked callees in both builds here have that field at +31.
The replay measures them with their own object offsets. A branch
mutation fails and a displacement mutation survives the mask. The log
retains the two reached objects, exact mismatch offsets, FDE range,
augmentation length, CFI and 28 LSDA bytes. The latter records agree
even for the mismatching code. CIE distance, initial PC and LSDA
pointer are placement dependent.

In both builds another **224-byte local definition with the same
mangled name** matches the RE-010 struct object. Its linked body agrees
outside all seven fields. Neither vote serializer calls it. The test
requires this distinction and resolves each call using the linked
displacement. No extra credit or reassignment of shared dependencies.

In #115 both drops use slot 0x64df4a0 for all three deallocation
sites, call 0x5b20290 twice, resume via 0x63f0a50 and use slot
0x64df4c0 on cleanup panic. The relative slots resolve to 0x635de30
and 0x1680cab. The 1005-byte nested drop is distinct from the
1005-byte 0x50f0be0 that the vote serializers call directly. The
probe checks slot reuse, the PLT jump shape and selected helper
sizes in the builds. Complete nested code, imports, allocator,
personality and cross-unit inlining remain open.
