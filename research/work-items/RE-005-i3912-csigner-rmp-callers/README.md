# RE-005 #3912 · CSignerAction MessagePack callers

Component action-wire. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c4e583b495. Can both tagged callers be reproduced, and
what distinguishes them when their unlinked instructions coincide?

## ELF evidence

The dispatch blocks in census.json load Action, CSigner, type and
CSignerAction with lengths 6, 7, 4, 13. Each passes the payload at
+8. These are two disjoint FDEs with different target body hashes.

| Profile | Dispatcher FDE start | Call | Callee FDE record | Complete interval |
| --- | --- | --- | --- | --- |
| owned | 0x36b3f80 | 0x36b5037 | 0x12bccb8 | [0x46da060, 0x46da502) |
| named | 0x36b1600 | 0x36b26b7 | 0x12bcda4 | [0x46da980, 0x46dae22) |

The resolved operands differ at exactly three offsets. These are
four-byte operand positions, one byte beyond each call opcode.

| Offset | Role | Owned target | Named target |
| --- | --- | --- | --- |
| +70 | serialize_unit_variant | 0x471c290 | 0x471c3f0 |
| +140 | serialize_struct_variant | 0x471d460 | 0x471cf80 |
| +1070 | end | 0x467ea80 | 0x467e6c0 |

The serializer assignments follow the separate struct variant
comparisons in RE-005-i3912-csigner-owned-variant and
RE-005-i3912-csigner-variant. A body-only comparison also accepts
the opposite pairing. The two independent profile builds produce
different symbol names and relocation tables with identical section
bytes. Count the two actual target intervals once each. There is one
distinct unlinked instruction pattern.

In both bodies +19 reads a byte. Zero branches to unjailSelf, one
selects jailSelf, the remaining path selects voteJail and supplies
eight bytes and a field count of two at +107 through +123. This
does not establish acceptance of invalid tag values by any parser.
The signer starts at payload +1. The first field calls 0x459eb40
with Address, allocates 64 bytes and tags the boxed result CSigner.
The field name is signer. The second calls 0x45a08d0 with Time
and uses jail_until. See RE-005-i3912-csigner-time for the nested
Time model. Both capacity checks lead on equality to calls through
0x64e5f98 resolving to 0x43bc0c0. Each buffer entry spans 80 bytes.
No vtable dispatch observed in these two extents.

## Rebuild and controls

driver.rs models only these arms and a function-pointer retention
case. Retain preserves generic method arguments and makes no claim
about a further node variant. The owned serializer holds Vec directly.
The named profile uses to_vec_named. The pinned Rust 1.95.0 build
uses one driver codegen unit, ThinLTO, opt-level 3, overflow checks
and inline threshold 275. The actual node profile remains unknown.

build.sh uses locked dependencies and an isolated serde 1.0.229
copy. It exposes tagged and buffering types, outlines unit, struct
variant and end, inlines field serialization, and adds an upstream
push instantiation to share vector growth. A closure borrows the
field vector during serialization and push. Without it a preliminary
one-unit build reloaded capacity from stack +0xb8 at the first
comparison instead of retaining r15, yielding 1,191 bytes. An
equal-length negative example in the earlier owned two-unit probe
boxed the opposite field. The reproducible threshold 180 control
yields 1,220 bytes. No vendor files changed.

Two independent build directories reproduce the records. Each
caller matches 1,085/1,186 bytes raw and 1,078/1,078 in both the
object and linked comparisons outside 27 four-byte PC32, PLT32
and GOTPCREL operands with addend -4. The verifier checks literal
contents, all resolved destinations, GOT entries, and the unwind
PLT slot. It flips one bit per byte, tests destination changes in
masked operands, and rejects one-byte truncations and extensions.
CIE and FDE match outside the personality displacement, CIE distance,
initial PC and LSDA displacement. All 84 LSDA bytes match. Equal
1,439-byte personality extents leave their body identity open.

## Remaining gaps

This profile reproduces the callers only. Node/build lengths for
owned unit, struct and end are 343/519, 648/566, 375/347, and for
named 325/878, 634/768, 375/347. Time is 279/615, growth 100/168
and malloc 194/178. The allocator comparison uses linked extents.
Both Content and map cleanup bodies have equal lengths but differ
outside their own relocations. The Address helper (295 bytes),
allocation error (19) and cleanup panic (20) agree off their own
relocations. No helper credit. Nested calls, helper unwind, global
placement and whole-ELF identity remain open.

## Reproduce

Use fresh directories from the repository root with GNU binutils,
pyelftools and cached locked dependencies. Static ELF readers come
from RE-005-i3912-tagged-order-arms. Neither node nor probes run.

```sh
d=research/work-items/RE-005-i3912-csigner-rmp-callers
bash "$d/build.sh" work/lane27/ca
bash "$d/build.sh" work/lane27/cb
python3 -B "$d/census.py" --builds work/lane27/ca work/lane27/cb
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

offline.log records the same files staged in work/lane27/callers.
Add --write to the paired check to regenerate bodies.bin and
census.json. Initial registration uses `python3 -B "$d/register.py"`
and `make catalogue`.
