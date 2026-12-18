# RE-004 #3908 — Tree iterators reached by the spot key sweep

Assets integration, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT probe from [spot sweep](../RE-004-node115-spot-sweep/) de443ad823.
Addresses are ELF VAs, ends exclusive. This is a second build of the
same typed Rust model. The three cursor targets are shared rust-alloc
dependencies. No registry delta or gate credit.

## Question and evidence

Can both nested spot map types produce the tree cursors used at all
ten direct calls in 0x229bce0..0x229c66a? The sweep at 0x2d2e980
calls collector 0x2369600 at 0x2d2ebaf. Its first and subsequent
steps call 0x229bce0 at 0x236961c and 0x2369745. Both hint calls
reach 0x229e160. See the prior sweep census for the incoming scan.

The step has two groups of five calls. In each group three inner
iterator calls alternate with two outer iterator calls. The probe
checks all ten PLT32 symbols, call offsets and signed displacements.
The first pass through this typed model produced a 2395-byte step.
[RE-009](../RE-009-node115-abci-user-chain-iterators/) at 392fa70233
already registered the 2442-byte target under DEX registry and
identified FusedIterator as a discriminator. Here both hybrid
variants delegate to iterators that stay exhausted. keys.rs makes
that property explicit and projects keys before the closure copies
each account into its inner iterator. The projection alone carries
no business meaning. This is one source shape consistent with the
observed code.

With both changes the step has the same unplaced SHA-256 as the
RE-009 rebuild and 2412/2442 raw bytes equal to the target. Placing
the ten PLT32 operands (four bytes, addend -4) gives exact equality.
The 56-byte local frame now agrees. The 1628-byte size hint at
0x229e160..0x229e7bc is raw identical. Both CIEs match, and the
76-byte and 60-byte FDEs agree outside CIE backlink and initial PC.
Neither has an LSDA. The checker rejects every low-bit flip, shifted
call destination and truncated body. The three cursors below were
previously registered as rust-alloc in the dependency shards. The
new evidence connects the five bodies in a single spot build,
including the two outer aliases.

| Target FDE | Call sites in 0x229bce0 | Inferred role | Raw equal |
| --- | --- | --- | ---: |
| 0x2385d50..0x2385f66 | 0x229bd18, 0x229bf54, 0x229c0cc | Trigger entries | 518/534 |
| 0x2385b20..0x2385d48 | 0x229bd8c, 0x229bf7f, 0x229c251, 0x229c46e | Accounts | 536/552 |
| 0x238ffe0..0x23901f6 | 0x229c196, 0x229c443, 0x229c621 | Running entries | 518/534 |

The outer cursor scales the key index by five then four at 0x2385cf1
and 0x2385cf5. Inner cursors use key stride eight and respective
value strides 88 at 0x2385f19 and 104 at 0x23901a9. These sizes
agree with Address, Trigger and Running in the Rust model. Two
distinct outer instantiations resolve to the same compiler section.
Selecting its relocation table by the primary section name recovers
the four fields for both aliases. The marker names and geometry alone
do not uniquely identify the original Rust types.

## Comparison

In the original sweep with 256 codegen units the outer symbol had 520 bytes and both inner
symbols 502. With six for twap_views, the three distinct STT_FUNC
extents equal all three complete target FDEs. Zero raw-identical,
three relocation-qualified, zero unmatched among the three cursors,
1572/1620 raw positions equal. Each symbol has two PC32 Location
references alternating with two GOTPCREL calls to unwrap_failed.
All four fields are four-byte operands with addend -4. No other masks.
The first pair starts at offsets 525 and 531 for accounts, 507 and
513 for each inner map. The second starts 15 bytes later.

Both compiler Location pointers have R_X86_64_64 relocations.
The two 24-byte target records at 0x642fbc0 and 0x642e318 point
to 0x43a956. All 95 path bytes and both sets of coordinates match
the compiler data, navigate.rs 534:47 and 161:36. The slot at
0x64df830 resolves to 0x1680c10. Its implementation remains open.
There are no vtable operands in these cursors.

The CIE and 40-byte FDE records agree outside personality, CIE
backlink, PC and exception table placement. Each 16-byte LSDA agrees
verbatim. Every single-byte low-bit flip, every one-byte destination
shift and truncation fails for each cursor. offline.log retains the
compiler and target bytes, hashes, relocations, negative controls,
frame data, call sites and symbol names. The alias is checked twice
and counted once.

## First collected row

The 15 collector differences outside RELA fields all fall between
0x23696b9 and 0x23696da. The node saves the allocation in RBP and
reuses RAX for RSP+112. Rust retains the allocation in both registers.
row.py follows the decoded register definitions and labels each byte
of the two stack loads. Both versions store bytes 128..143 to heap
offset 16 then bytes 112..127 to offset zero. Both write the capacity
and allocation pointer to stack offsets 8 and 16. Shifting either
the high load or high store by a byte fails this check. There is no
branch into the copy and no read of the differing RAX through the
memcpy call at 0x23696f3. That nonvariadic call returns its destination
in RAX under the ordinary ABI. This comparison assumes a successful
allocation disjoint from the stack, valid storage and ordinary memcpy.
It establishes the local writes only. The collector remains unmatched.

## Growing the snapshot

At 0x2369778 the collector passes alignment 8 and element size 32,
then calls 0x231e050 at 0x236978b. The collector's eleven operands
resolve to the step and hint twice each, allocation and failure
handlers, memcpy, reserve, release and unwind. The checker follows
the actual reserve symbol from this collector. Both growth sections
are under .text.unlikely. Looking only for .rela.text.<symbol> missed
all seven fields. Matching the relocation section's sh_info to the
function section resolves them.

* 0x231e050..0x231e0de has 130/142 raw bytes equal. GOTPCREL fields
  at +19 and +138 select handle_error through 0x64df498. PLT32 at
  +96 calls finish_grow. For 32-byte rows the minimum capacity is
  four, raised to the larger of twice the current capacity and
  length plus requested growth. Carry on the latter addition
  reaches the failure path at 0x231e05f.
* 0x231dc90..0x231dd79 has 217/233 raw bytes equal. Four GOTPCREL
  fields at +111, +125, +168 and +179 select rallocx, realloc,
  mallocx and malloc. offline.log records the six relative slots
  across both helpers and the collector, including sdallocx. The
  checker also verifies the memcpy GLOB_DAT and the unwind PLT jump
  and JUMP_SLOT by symbol.

Both shared helpers agree after placing four-byte fields with addend
-4. Both have matching CIEs, FDEs outside backlink and PC, and no LSDA.
The same corruption checks apply. The collector's CFI and 20-byte
LSDA agree. The downstream allocation, failure and external routines
remain unverified. This adds no asset windows.

## Map cleanup reached from the event destructor

The sweep calls the signal routine. Its unwind path reaches shared
event drop at 0x2ddd6e0..0x2dddbaa, as recorded in
[removal and signal](../RE-004-node115-spot-removal-signal/).
The signal creates tag 4. This comparison concerns two other
branches of the shared destructor and does not attribute their
producers to the sweep.

The 256-unit build in that packet left 14 differences outside
relocations at 0x24722c0 and only 140/938 raw bytes equal at
0x24432e0. In this six-unit build both helpers match after placement.
The comparator follows the actual symbols in the event object.
Several other dying_next instantiations have exactly 938 bytes.
Length alone would not select the one called here.

| Complete FDE | Incoming instructions in #115 | Raw equal | LSDA bytes |
| --- | --- | ---: | ---: |
| 0x2dfdc40..0x2dfdd2e | 0x2ddd957 tail jump | 194/238 | 36 |
| 0x24722c0..0x247259a | 0x2dfdcf9, 0x2dfdd0c, 0x2dfdd1b | 706/730 | 16 |
| 0x24432e0..0x244368a | 0x2dddabe, 0x2dddae6 | 906/938 | 20 |

All three are relocation-qualified. The 25 four-byte operands have
addend -4. offline.log gives the source RELA offsets, kinds and
symbols, decoded destinations, both bodies and both frames. The
alternative reached through index 5 of the table at 0x6156d0 releases
six possible byte buffers and calls the same BTreeMap destructor for
the first tree, the second tree and cleanup on unwind. The previous
two reversed move pairs at +67 and +428 now agree in order.
The map destructor and destructive cursor each reference the release
slot four times. Section-symbol PC32 fields now lead to Location
records at 0x642fba8 and 0x642fc20. Their absolute pointer relocations
and all 95 bytes of the path agree with navigate.rs at 600:48 and
198:39. The unwrap slot is shared with the borrowing cursors.
The alternative also reaches panic_in_cleanup via 0x64df4c0 and
the unwind PLT entry. These external implementations remain open.

CIEs agree outside personality placement, FDEs outside the CIE
backlink, PC and LSDA placement, and all three LSDAs byte for byte.
Each body rejects all low-bit flips, moved bindings and truncation.
The two shared map functions already have dependency records
node115-rsc-24722c0 and node115-w20-sysroot-mono-24432e0.
The alternative repeats the earlier result. None is new credit.

### Bounds of the event comparison

The event body remains unmatched at 1167 versus 1226 bytes. The
dispatch subtracts two from the first word, selects seven on borrow
and branches above seven to 0x2ddd95c. For index five the target
table gives 0x2ddd942. The checker decodes eight signed offsets and
checks the corresponding object table's PC32 relocations. It walks
the dispatch, the default arm and index five, following both sides
of local branches and pairing their destinations one to one. It
stops at the indirect dispatch and enters index five separately.
The other table entries are checked for destinations only.

The selected 160 instructions have 522/565 raw bytes equal. Offset
differences are confined to local jump destinations and eight
checked relocation operands. This is a control-flow comparison only.
No other arms, unreachable padding or whole event frame are included.
Changing the default branch, sentinel test, vector scale, alternative
jump or first cursor call fails. Both full bodies are in offline.log.

At 0x2ddd966 the overflow test after negation separates the minimum
signed 64-bit word from the ring path. The tree path builds front
and back cursor state, calls dying_next and releases vectors with
capacity times eight. The ring path walks up to two spans of 48-byte
entries and uses the same vector scaling. This agrees with the
model's hybrid map from a 20-byte key to Vec<u64>. Type and business
identity are inferred. map.rs checks layout and drops synthetic empty,
reserved, wrapped and tree-backed events, including 11 and 12 entries
and a 144-entry tree. These checks exercise the new Rust only.

## Two copies of the recursive payload destructor

Table index 1 enters 0x2ddd8e9 in the same event. Two calls from
that arm reach 0x2df90b0. The ordinary six-unit build generated
196 bytes for its local Prefix destructor. It called an outlined
vector destructor. With the same Rust input and six units, using
`cargo +1.95.0 rustc --bin view_probe` with
`-Cllvm-args=-inline-threshold=210` in the final build produces the
two required 297-byte functions. This is a controlled compiler
experiment. The original threshold is unknown. The alternate event
is only 726 bytes and outlines map cleanup. Its two calls at +0x1ca
and +0x232 have PLT32 relocations against the same local section.
The alternate event itself is unmatched.

| ELF FDE | Binding in object | Incoming calls | Raw equal |
| --- | --- | --- | ---: |
| 0x2df90b0..0x2df91d9 | Local | 0x2ddd923, 0x2ddda5f | 253/297 |
| 0x230af10..0x230b039 | Global | 0x2df9110, 0x2df9180, 0x230af70, 0x230afe0 | 253/297 |

Both object sections have the same unplaced bytes. At offsets
+97 and +209 both point to the **global** symbol. The first edge
is the ordinary loop and the second continues cleanup after an
exception. The copies each have 11 four-byte operands with addend
-4. Besides the recursive PLT32 pair, two PLT32 operands select
_Unwind_Resume and seven GOTPCREL operands select sdallocx six
times and panic_in_cleanup once. Placement reproduces each full
target with zero other differences. Each rejects 297 low-bit flips,
11 shifted destinations and truncation. These are two physical
instances of one body. Storage owns the existing 0x230af10 record
and node-runtime already records node115-xcopy-2df90b0. No assets
credit is added.

The 168-byte stride, three byte-buffer releases and recursive vector
are consistent with the storage [node comparison](../RE-009-i3910-storage-snapshot-drops-wave2/).
The local and global FDEs match the respective compiler records
outside CIE backlink, initial PC and LSDA placement. The CIEs agree
outside the indirect personality field. The node resolves that field
through slot 0x64efa28 to 0x5cad7b0. The two 28-byte exception tables
at 0x286290 and 0x20dcd0 agree verbatim with the compiler, including
the type-table header ff9b15. In both, the call at +96 has cleanup
at +183 and the region containing +208 has landing pad +291 with
action 1. The personality implementation and external unwind behavior
remain open.

The event's own LSDA at 0x283754 independently constrains the model.
The normal path reads the optional vector 168 bytes after each
recursive record. The two landing pads select that same field before
calling 0x2e022c0 at 0x2dddb9d and resuming unwind. R14 already
holds the event pointer plus eight.

| Call | Prefix offset | Normal tail | Landing pad | Offset added to R14 |
| --- | ---: | ---: | --- | ---: |
| 0x2ddd923 | 8 | 176 | 0x2dddb8f | 168 |
| 0x2ddda5f | 16 | 184 | 0x2dddb85 | 176 |

The first layout test failed with 16 versus 8 for the short arm.
The long arm uses the first payload word, and the short arm starts
eight bytes later. map.rs now checks both observed positions and
both tails, drops zero, one, two and sixteen children with an optional
grandchild, and includes the empty variant. These names describe
the probe. Contents, original field types and producers are unknown.
The event LSDA analysis is target-only. No unwinding was triggered.

## Error path from the spot signal

The sweep reaches 0x2d32af0. Can the removal result carry a real
drop implementation in the same build, replacing the earlier
opaque Failure::dispose boundary? In a separate integration build,
errors.sh uses the [RE-005 error model](../RE-005-node115-error-drop-glue/)
from 64667fec4e and the same typed spot inputs. It keeps the
RE-005 locked dependencies and moves the allocator declaration to
the final probe. This is a probe layout, with no claim about
the original crate graph.

The removal at 0x2d2d020 writes u16 tag 212 at result +16 at
0x2d2d616. Signal copies 112 bytes from there and calls 0x2df6730
at 0x2d32baa. The corresponding object relocation at +186 targets
the local destructor for the same Rust error type returned by both.
Index 151 of the outer table at 0x615708 reads the signed word at
0x615964 and selects the return at 0x2df68cf. Tags 61 and 216
select 0x2df67f6 and 0x2df68bd. None of the nested drop calls are
needed for this miss. The separate release of the incoming reason
still depends on its signed capacity.

The unchanged RE-005 filler with alignment 16 failed the 112-byte
compile-time assertion. Replacing the non-owning tag-zero layout
carrier with six u128 words gives the observed 112-byte payload,
16-byte alignment and 128-byte result. The original tag-zero
contents are unknown. Exposing only Inner and std::io::Error drop
pointers in an exploratory six-unit build allowed the outer drop
to inline into a 1190-byte signal. Requesting the outer drop as
well produced a 748-byte signal. With the allocator in the library
the nested bodies measured 173, 357 and 195 bytes. Moving it to
the binary produced the lengths below. The six-unit build also
failed the removal check on a helper extent. The retained build
uses 256 library units and 16 final units, with ThinLTO in both.

| ELF FDE | Raw equal | Four-byte fields | LSDA VA | Bytes |
| --- | ---: | ---: | --- | ---: |
| 0x2df6730..0x2df6918 | 448/488 | 12 | 0x285e54 | 20 |
| 0x2df7230..0x2df7301 | 189/209 | 5 | 0x285fac | 16 |
| 0x2dfd080..0x2dfd204 | 360/388 | 8 | 0x2868fc | 28 |
| 0x2dffc10..0x2dffcf2 | 210/226 | 4 | 0x286dc0 | 20 |

All four are local to the object containing signal. Their 1311
unplaced bytes agree with [the JSON drop build](../RE-005-i3912-twap-json-drop/)
at afd290e1b6. Against the ELF, 1207 bytes are raw equal.
All four complete bodies agree after placement. errors.py checks
PC32 references to four tables, PLT32 edges between functions
and to unwind resume, and GOTPCREL references to sdallocx.
Addends are -4 except the outer subtable references at +84 and
+368 with addends 620 and 724. Switching the base back to the
start of the shared rodata section before placement avoids adding
the subtable offset twice. All 225 case entries are independently
placed from the compiler's PC32 records. Each rejects a low-bit
flip. All 1311 code flips, 29 binding shifts and four truncations
also fail. The CIEs agree outside personality placement, FDEs
outside CIE backlink, initial PC and LSDA address. The four
exception tables agree byte for byte.

| Protected call | Landing pad | Operand |
| --- | --- | --- |
| 0x2df68eb | 0x2df68fd | 0x2df7230 |
| 0x2df7271 | 0x2df72ba | RAX |
| 0x2dfd10e | 0x2dfd1cd | RAX |
| 0x2dfd18b | 0x2dfd1cf | RAX |
| 0x2dffc8c | 0x2dffcbd | RAX |

The four indirect regions each cover a three-byte argument move
and a two-byte call. The dynamic vtables, the indirect tail jumps
at 0x2df676a and 0x2dffc5b, external allocator and unwind behavior
remain unresolved. No exception was injected.

This build preserves the prior qualified removals 0x2d2d020 and
0x2d2f510 and both views 0x2a81550 and 0x2a80cb0. The signal
remains 748 versus 750 with 112 equal raw positions. Its 12 call
roles, including the substituted drop, and the original reorder
and register checks pass. Helper mismatches at 0x2db1cb0,
0x2442070, 0x244ea80 and 0x2470130 remain in errors.log.
No additional windows or twin credit. Ten synthetic tests include
the absent account at keys zero and u64::MAX, both outer switch
endpoints and a nested owning variant. These exercise Rust only.

## Tree cleanup after removal

The normal six-unit build resolves the two iterator mismatches in
[trigger removal](../RE-004-node115-spot-trigger-removal/). Retaining
the function pointer for `Accounts::<Running>::entry_ref` in an
additional six-unit build resolves the outer running map destruction.
No code from the ELF enters either build. These are alternative
compilation contexts for the same two map types. This test does not
establish that the node takes this pointer.

| ELF FDE | Raw equal | Fields | LSDA VA |
| --- | ---: | ---: | --- |
| 0x2442070..0x244241a | 906/938 | 8 | 0x21b610 |
| 0x244ea80..0x244ee2a | 906/938 | 8 | 0x21ba5c |
| 0x2442b80..0x2442f2a | 906/938 | 8 | 0x21b64c |
| 0x247b480..0x247b8a9 | 1041/1065 | 6 | 0x21dc7c |
| 0x2470130..0x2470559 | 1041/1065 | 6 | 0x21d6a4 |
| 0x2471630..0x24716bb | 135/139 | 1 | none |
| 0x24b16a0..0x24b17d4 | 288/308 | 5 | 0x220e5c |
| 0x24b0880..0x24b092b | 163/171 | 2 | none |

The two removal bodies in the normal build match the earlier
1387-byte and 2361-byte objects. At 0x2d2f8c6 and 0x2d2fa06 the
first calls 0x2442070. The second calls 0x244ea80 at 0x2d2d566
and reaches it again via 0x2d2d8d7 and 0x24716a6. Both iteration
functions contain four immediate internal node sizes, 0x490 for
trigger and 0x540 for running. Their code differs at 44 positions
even after excluding direct call and RIP-relative operands.

The call at 0x2d2f535 reaches 0x2db1cb0. This account lookup
still differs at 35 non-relocation positions. The call operands at
0x2db1d71 and 0x2db1dfd both select 0x247b480. Calls at 0x2db1ea8,
0x2db1eb3 and 0x2db2029 select 0x24b16a0. That slice destructor
reaches 0x2442070 at 0x24b1786. Its exception table protects
offsets 224..235 with landing pad +263. The cleanup calls
0x24b0880 at 0x24b17bc, reaching the same iterator at 0x24b0916.
Action 1 routes a second exception to +302.

The normal build emits a 96-byte drop at the edge from 0x2d2d85d
to 0x2470130. With the additional pointer, the same 2361-byte
caller now references a 1065-byte drop. This changes the first
store at 0x2d2f510 to 2537 bytes, so only its normal build is a
match. Retaining just a drop pointer to the running accounts in
an exploratory build left the 96-byte mismatch unchanged.

The two 1065-byte drops are distinguishable at 82 positions outside
direct call and RIP-relative operands. Both call 0x2442b80 at
+104 and +177. The inner allocations have leaf and internal sizes
0x430 and 0x490 for trigger, 0x4e0 and 0x540 for running. For the
compact form the trigger code at 0x247b78a scales capacity by
32 then three. Running uses 112 at 0x247043a. This agrees with
the probed 96-byte and 112-byte rows. A first check expecting
the same register-call offset +784 for both failed. The shift
and LEA put the trigger release at +788.

The checker follows register definitions over normal control flow,
assuming the System V callee-save rules. Each of six RBX calls in
the three iterators and eight R12 calls across the outer drops is
fed by a load from 0x64df4a0. The Location records at 0x642fba8
and 0x642fc20 match navigate.rs 600:48 and 198:39. Allocator,
panic, personality and unwind implementations remain open.

Across eight distinct, previously registered shared FDEs the
unplaced comparison gives 5386/5562 raw bytes equal. All eight
match after placing 44 four-byte PC32, PLT32 or GOTPCREL operands
with addend -4. Every low-bit flip, binding shift and truncation
fails. The CIEs and CFI agree outside placement as above and all
six LSDAs agree byte for byte. The log repeats three checks across
builds without counting them twice. No new registry or gate credit.

The new Rust test removes from trees of 32 and 33 entries. It
checks trigger priority, both inner representations and the outer
running map after removing the last row of one account. The
thresholds come from the unsigned comparisons against 32 at
0x2d2f789, 0x2d2d417 and 0x2d2d772. Only the model runs.

### Account entry stores

All 35 residual byte differences in 0x2db1cb0 fall in five short
sequences checked by entry.py. For identical input registers at each
sequence and disjoint key, result and scratch storage, symbolic
evaluation recovers equal ordered stores on both sides. For example,
the ring miss writes the 20-byte key at result +32, the vacant
tree arm at +40. The vacant arm copies a separate stack word at
+60. Its contents are unspecified. On the empty-tree path the
pointer to map +8 stays in a register. The other tree paths use
the same pointer saved at stack +16. Offsets +0x174, +0x2e6 and
+0x335 are store displacements. Shifting any one by a byte breaks
the corresponding comparison. This local result assumes the same
live inputs and branch choices. It does not establish equivalence
of the search loop or resolve the lookup's register allocation.

## Reproduce

From the checkout root on Linux x86-64 with the vendored dependencies,
Python 3.12, Capstone 5.0.7, pyelftools 0.33 and rustc 1.95.0, run

```sh
p=research/work-items/RE-004-node115-spot-sweep-trees
bash "$p/check.sh" >work/spot-sweep-trees.log
# The separate error build needs the locked RE-005 dependencies cached.
bash "$p/errors.sh" >work/spot-errors.log
objdump -d -Mintel --start-address=0x2db1cb0 --stop-address=0x2db2088 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2d2f510 --stop-address=0x2d2fa7b artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2d2d020 --stop-address=0x2d2d959 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2470130 --stop-address=0x2470559 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x247b480 --stop-address=0x247b8a9 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2471630 --stop-address=0x24716bb artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x24b16a0 --stop-address=0x24b17d4 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x24b0880 --stop-address=0x24b092b artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2442070 --stop-address=0x244241a artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x244ea80 --stop-address=0x244ee2a artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2442b80 --stop-address=0x2442f2a artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2d32af0 --stop-address=0x2d32dde artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2df6730 --stop-address=0x2df6918 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2df7230 --stop-address=0x2df7301 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2dfd080 --stop-address=0x2dfd204 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2dffc10 --stop-address=0x2dffcf2 artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2df90b0 --stop-address=0x2df91d9 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x230af10 --stop-address=0x230b039 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2ddd6e0 --stop-address=0x2dddbaa artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2dfdc40 --stop-address=0x2dfdd2e artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x24722c0 --stop-address=0x247259a artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x24432e0 --stop-address=0x244368a artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2369600 --stop-address=0x23697f9 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x231dc90 --stop-address=0x231e0de artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x229bce0 --stop-address=0x229c66a artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2385b20 --stop-address=0x2385f66 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x238ffe0 --stop-address=0x23901f6 artifacts/node/115/hl-node
```

The script checks the sweep manifest, reuses its assembly and test
steps, adds keys.rs, substitutes the two key projections and sets
the package codegen-unit count to six. Both clean
offline builds retain ThinLTO, overflow checks, save-temps, four
jobs and the same Cargo.lock. Each build repeats the final ThinLTO step with the alternate
threshold for the recursive comparison. A third build adds the running
entry reference at the default threshold. check.sh selects the objects
by the active Cargo executable hard link on Linux. Only synthetic
Rust tests execute.

## Results and limitations

For the five unique iterator targets, one raw-identical and four
relocation-qualified bodies give 5612/5690 raw equal positions.
The 782-byte sweep object persists. The collector still has 15
non-relocation differences in 505 bytes. The alternative build
changes signal to 742 versus 750. The views have the target lengths
1304 and 1167, with hashes in offline.log. No combined match of the
whole sweep path is claimed.

The twelve tests include all 16 tree and wrapped ring combinations,
maximum and zero keys, empty repeat sweeps and interrupted cleanup.
These only test the model. Next isolate the first-row stack address
selection in the collector and the remaining signal mismatch.
