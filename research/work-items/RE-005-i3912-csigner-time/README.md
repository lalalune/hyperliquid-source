# RE-005 #3912 · CSigner voteJail time buffering

Component action-wire, dependency vendored-crates. Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Inputs from 80ec0ff75d. Does the tagged CSigner writer buffer jail_until
as a single Time? The compiled comparison covers one serde helper.
No first-party credit, caller credit or gate change.

## Evidence

ELF VAs. In the dispatcher at 0x36aef70 the block at 0x36afe62 loads
Action, CSigner, type and CSignerAction, then calls 0x46da510 at
0x36afec1. In that 1,121-byte FDE the third arm loads voteJail at
0x46da562. It takes the signer from +1 and the second field from +24
(0x46da708). At 0x46da751 it loads Time, passes length four and calls
0x45a08d0 at 0x46da768. Its success path places jail_until and length
ten at 0x46da802 and 0x46da80d. The calls at 0x46da328 and 0x46dac48
also pass Time. census.json contains the dispatch block and all three
local call blocks. The other two callers remain uncredited.

FDE 0x12b351c spans [0x45a08d0, 0x45a09e7). Offsets in that extent:

* +35 calls 0x4641080. The tag 28 branch at +40 returns the error
  unchanged via +186. The success path requests 64 bytes twice at
  +49 and +125. Both indirect calls use slot 0x64df480.
* Each success copies four 16-byte words into the allocation. At +99
  and +171 the code stores tag 19. The first wrapper uses the fixed
  name at 0x459f78 and length four. The second uses the incoming
  string and length saved in r15 and r14. All three callers supply
  the same four bytes as the inner literal.
* The null checks branch to +199 and +217, which pass alignment 8
  and size 64 to 0x141e251. Two cleanup paths drop Content through
  0x46ecd10 before resuming unwind. The PLT entry at 0x63f0a50 is
  checked through its JUMP_SLOT, including the symbol name.

## Interpretation and comparison

The two tag-19 stores agree with nested Content::NewtypeStruct values.
driver.rs uses a second Time around the Time(NaiveDateTime) in
src/node115-alt-trading-action-serialize/src/user.rs. The compiled
CSignerAction calls the helper with Time and length four. Removing
only the outer wrapper leaves a 295-byte Address instantiation and
eliminates the 279-byte helper. The CSigner arm changes from 771 to
547 bytes. Its target extent remains unmatched. This establishes the
buffered structure for this path. Private type names, the reason for
two wrappers and other wire formats remain unresolved.

Two clean Linux builds using rustc 1.95.0, ThinLTO, eight codegen units,
checked overflow and the pinned harness give identical records.
239/279 raw object bytes match. Both object and linked code match all
235 bytes outside eleven four-byte PC32, PLT32 or GOTPCREL operands
with addend -4. census.py checks the operand roles and destinations,
flips one bit at each byte and rejects short and long extents.
The CIE and FDE agree except for the personality pointer, CIE distance,
initial PC and LSDA pointer. The 44 LSDA bytes including the call-site
table and catch-all match. The indirect personality resolves on each
side to a 1,439-byte FDE. Its equivalence remains open.

## Remaining gaps

0x4641080 has the same 382-byte extent but loads the first pointer
earlier in #115. The vtable reference moves from operand +65 in the
build to +68 in the node. The comparison preserves the resulting
differences. The String table at 0x6493700 has size 24 and alignment
8. Its drop, write_str, write_char and write_fmt entries and the
two formatter calls through slots 0x64e1158 and 0x64e1160 resolve to
functions matching outside their own object relocations. The latter
pair agree with chrono 0.4.38 NaiveDate and NaiveTime debug formatting.
These six checks support the time interpretation. The allocator at
0x6355830 differs in length (194 vs 178 compiled). Content drop,
allocation error and cleanup panic match outside relocations.
Deeper operands, helper unwind, allocator internals, linked placement
and whole-ELF identity remain open. Next isolate the two variant
calls and field pushes in 0x46da510.

## Reproduce

From the repository root with cached locked dependencies, binutils,
pyelftools, Python 3.12 and rustc 1.95.0. Use fresh directories. No
target or compiled probe execution. The reader and helper comparisons
are reused from RE-005-i3912-tagged-order-arms.

```sh
d=research/work-items/RE-005-i3912-csigner-time
bash "$d/build.sh" work/lane27/ta
bash "$d/build.sh" work/lane27/tb
python3 -B "$d/census.py" --builds work/lane27/ta work/lane27/tb
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Use --write on the two-build comparison to regenerate bodies.bin and
census.json. Registration uses `python3 -B "$d/register.py"` followed
by `make catalogue`. This keeps the window with the Address and tagged
variant instances in fp-action-wire and preserves the dependency tag.
