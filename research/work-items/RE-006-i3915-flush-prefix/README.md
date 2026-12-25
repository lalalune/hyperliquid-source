# RE-006 #3915 · Does the same participant layout explain both release paths?

Orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs, exclusive ends. Extends [flush-update](../RE-006-i3915-flush-update/README.md)
on bases c1313ffac9 and 435cc5d468. The flush-update MANIFEST.sha256 has digest
`256ca6863ff37e69da491bdea1e353221a6e56559d859553cf0ff0a14d0f47e6`.
All helper comparisons are confirmations of
existing coverage. No new registration, gate or denominator claim.

## Observations

On a failed clone the journal releases only the initialized prefix.
The previous probe used a signed capacity check in both cleanup paths.
Its complete pair matched after placement, but the partial release was
105 bytes against 153. The target partial loop distinguishes zero and
the high-bit-only capacity with two separate checks. The full pair
tests signed positivity. A single typed model now generates both forms,
in different builds.

| Journal FDE | Clone calls | Landing pad | Partial release | Full release | Iterator |
|---|---|---|---|---|---|
| 0x593a7a0..0x593b2e3 | +50d, +58d | +976 | 0x5b10200 | 0x5945b10 | 0x594c310 |
| 0x593b2f0..0x593be33 | +50d, +58d | +976 | 0x5b10200 | 0x5945b10 | 0x594c310 |
| 0x593be40..0x593cac6 | +669, +6de | +b52 | 0x5b12af0 | 0x5947070 | 0x594d4d0 |
| 0x593cad0..0x593d756 | +669, +6de | +b52 | 0x5b12af0 | 0x5947070 | 0x594d4d0 |

Offsets in the table are hexadecimal. The replay checks the node
digest and runs [prefix.py](../RE-006-i3915-book-event-release/prefix.py),
requiring exact agreement with its saved call-site and instruction log.
RSI gets R14, zero for the first clone and one for the second, on entry
to the partial release. RDI points at the first side at RSP+0xf0 on
perp and RSP+0x260 on spot. Only the second failure can read this side.
The target slice has stride 288 or 296 and the qword capacities at
+184 and +88 or +192 and +96 respectively. A dword 2 at +48 or +56
suppresses access to the second capacity. The order is outer then inner.

## Implementation and comparison

[prefix.rs](prefix.rs) uses an optional slot with an optional vector,
plus another optional vector. Both fields are initialized. The probe
assembles a pair with an initialized length and transfers ownership
only after both writes. It passes a raw slice to an out-of-line drop
on unwind. Only valid Rust option representations are modeled. On corrupt
values in the negative signed range other than the sentinel, the machine
predicates can disagree. No such value is constructed as a vector.

| Role | Target bytes each | One codegen unit | Sixteen codegen units |
|---|---:|---:|---:|
| Partial, both widths | 153 | 105 | 153, 150 raw equal |
| Pair, both widths | 140 | 140, 128 raw equal | 185 |
| Iterator, both widths | 194 | 194, 174 raw equal | 194, 174 raw equal |
| Perp journals | 2883 | 2515 | 2497 |
| Spot journals | 3206 | 1829 | 1877 |

The two call sites in each Rust body share one protected landing pad.
On spot R13 carries the count to RSI. The perp build spills the count
at RSP+0x18. The one-unit perp build uses target stack offsets for both
prefix and working pair. The sixteen-unit build uses +0xb0 and +0x8d8.
Both spot builds use +0x128 and +0x698. Rust performs fewer intermediate
copies. The checker verifies both pads, selected count setters and
arguments, first copy width and destination, and the relocation to
release_partial. It rejects six instruction mutations and two changed
landing pads per body. This is a projection of each path.

### Standard array construction

The second experiment removes the custom guard and pair constructor.
At sixteen codegen units, replacing `std::array::from_fn(|_| duplicate(&mut it))`
with `[(); 2].map(|_| duplicate(&mut it))` changes the array guard
from 140 to 153 bytes in both venues. Its PLT32 reference in each
unwind path resolves by symbol name to the guard in the same set of
objects. Both map guards place exactly, including CIE and FDE. The
full pair still takes 185 bytes. This supplies a standard Rust source
of the observed cleanup pattern. It does not identify the original API.

| Constructor | Perp loop | Spot loop | Partial | Pair | Iterator |
|---|---:|---:|---:|---:|---:|
| array map | 2653 | 2078 | 153 | 185 | 194 |
| from_fn | 2728 | 2005 | 140 | 185 | 194 |

[moves.py](moves.py) follows both successful clone returns through the
eight copy calls in each map loop and each node loop. The sources form
a chain through three temporaries into the initialized prefix. Both
iterations reuse the same scratch slots. The second destination follows
the first by exactly one participant width. These are byte offsets
relative to RSP, in hex.

| Machine code | Clone output | First three destinations | Final destinations | Clone calls | Shared pad |
|---|---|---|---|---|---|
| Node perp | cb0 | 1008, b90, dd0 | f0, 210 | 50d, 58d | 976 |
| Rust perp | d90 | c70, b50, eb0 | b0, 1d0 | 452, 4c9 | 8b1 |
| Node spot | 7f0 | 130, e00, 920 | 260, 388 | 669, 6de | b52 |
| Rust spot | dc0 | c98, 928, a50 | 130, 258 | 3e8, 450 | 7c7 |

On spot, the node loads R13 from RSP+0x7f0 at +0xc7 and +0xaf6
with LEA. The checker follows table slot six to +0x514 and checks
that the dispatch and pending arm preserve R13 until the first
clone. On the Rust side it checks the three duplicate loads for RBP
and the indirect call, without proving every incoming path to RBP.
Calls are assumed to respect the System V ABI. Both node families load
the copy routine from 0x64df508, a GLOB_DAT for memcpy. The allocator
slot has a RELATIVE relocation to 0x635de30. The checker rejects
changes to each copy length, the second count and both landing pad
expectations. These 88 checks supplement the 64 explicit-guard
controls. The code, call-site tables and paths are in records.json.

### Comparison totals

All fourteen equal-length comparisons across the four trials place exactly
using only object PLT32 and GOTPCREL fields with addend -4 and observed
node destinations. The partial helper uses one displacement at +0x2b
to allocator slot 0x64df4a0. Every destination is shifted by four as a
negative control. Full CIE and FDE placement succeeds for both partial
helpers and the one-unit pair and iterator helpers. The sixteen-unit
iterator FDE fails strict comparison. Its 88 bytes include four extra
trailing CFI no-ops. Rechecking just the shorter length with its corrected
length field explains this difference, including the LSDA match. Both
forms are retained in [records.json](records.json). No code is padded,
cropped or masked. [bodies.bin](bodies.bin) holds unplaced compiler output.
The iterator appears in all trials. Across ten distinct target FDEs,
six have a matching code candidate after placement and four remain
unmatched. No single build matches all six helpers.
Across 40 object bodies (40,408 bytes) there are zero raw-equal,
14 placement-only and 26 unequal-length comparisons. The original
object bytes and common-offset differences are retained even for unequal
extents. These counts include alternative builds and give no new credit.

## Reproduce

From the repository root with Python 3.12.3, Capstone 5.0.7, pyelftools
0.33 and rustc 1.95.0 (59807616e), run

    p=research/work-items/RE-006-i3915-flush-prefix
    rustfmt +1.95.0 --edition 2024 --check "$p"/{prefix,fixtures}.rs
    python3 -B "$p/replay.py" >work/flush-prefix.log
    diff -u "$p/offline.log" work/flush-prefix.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Initial recording used --write. The driver composes the same MIT sources
as flush-update, replacing side.rs and selecting the array constructor. No Cargo
dependencies. It runs twice in separate temporary directories under
work/ per venue and trial, with these commands

    rustc +1.95.0 --edition=2024 --cfg "$venue" --cfg optional --test test.rs -o tests
    ./tests --test-threads=1
    rustc +1.95.0 --edition=2024 --cfg "$venue" --cfg optional -Copt-level=3 -Coverflow-checks=yes -Crelocation-model=pie --crate-type=rlib -Ccodegen-units="$n" -Csave-temps batch.rs

Only the synthetic host tests execute. [fixtures.rs](fixtures.rs)
adds empty, single and complete prefixes with absent, empty and allocated
outer storage for the explicit guard. All builds run the previous failure-injection tests. The live helpers
and original Rust types remain unidentified. No cross-build linking,
allocator equivalence, vtable or whole-node claim. Next recover the projection moves outside the pending arm on spot,
where the map body remains 1128 bytes short.

## Spot query return convention

The separate stage in flush-update uses a tuple for the query result,
but the joined probe uses an array. These have different call ABIs
with this compiler. [query.rs](query.rs) tests the distinction in the
whole spot loop with both state sizes. It keeps the outgoing pair as
two consecutive words in either case. The probe takes ownership of a
vector, drains it by replacing it with an empty vector and drops the
reset header. It includes an intermediate optional input, a non-Copy
small payload, field-wise moves and a ManuallyDrop round trip for the
output. These choices exercise compiler lifetimes and layout. The
metadata projection splits three bytes, 33 opaque bytes and a final
u32 after the first word. Other interpretations remain possible.

| Spot journal | Query | Finish | Consumer | Query and finish pad | Consumer pad | Record base at RSP | Code bytes |
|---|---|---|---|---|---|---|---:|
| Both node FDEs | 8a6 | 8c5 | ad4 | b6d | b8a | 260 | 3206 |
| Tuple, both | 8d9 | 8fc | b26 | bb1 | bc3 | dc8 | 3245 |
| Array, both | 8cc | 8e4 | b0b | b96 | ba8 | dd8 | 3218 |

The first six numeric columns are hex offsets. In the node, query
receives the book, index and key via RDI, RSI and RDX. The caller
saves RAX and RDX at +0x50 and +0x48, calls finish and later reloads
both words for stores at +0x4e8 and +0x4f0. The tuple version uses
the same arguments and return registers, saves at +0x40 and +0x38
and stores at +0x1050 and +0x1058. Both put the pair 648 bytes
into the outgoing record. With an array return, RDI points at
+0x150 and the three inputs shift to RSI, RDX and RCX. The caller
copies the result through +0x40 using XMM0. The shorter candidate
therefore fails the query ABI check. Both candidates reproduce the
sequence of 18 large EDX immediates, including four 600-byte lengths.
That check alone gives no information about the copy addresses.

[query.py](query.py) follows the straight-line path and direct jumps
from argument setup to the consumer. It checks selected instructions,
relocations, all three call-site routes and the sequence of large
immediates. It does not prove absence of aliases or the callees'
behavior. [query.json](query.json) retains each path, full comparison
and call-site data. The four additional bodies in [query.bin](query.bin)
are all unequal in extent, 12,926 object bytes in total. At common
offsets the tuple has 277 equal bytes each and the array has 256 and
258. The 76 controls change an instruction operand or expected landing
pad in each of the six traces. No new target or helper credit.

Reproduce from the same root after the prefix checks with

    rustfmt +1.95.0 --edition 2024 --check "$p/query.rs"
    python3 -B "$p/query.py" >work/flush-query.log
    diff -u "$p/query.log" work/flush-query.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

The driver uses the same pinned MIT allocator and types, the participant
definition from prefix.rs and the dedicated Rust projection. It runs
the same host failure scenarios with the owned input. It builds twice
with the commands above using spot, replacing the archive options
after --crate-type=rlib with --emit=obj -Ccodegen-units=1 and adding
--cfg indirect to both rustc invocations for the array control.
Initial recording used --write. Next resolve the tuple candidate's
0x11b8 stack allocation against 0xf28 and check the cleanup jump table.

## Are the last four bytes a field?

The query experiment above assigns the final four bytes of Metadata to
a u32. A direct copy from an existing record and a field-wise move of
a new record distinguish that interpretation from trailing padding.

### Node observations

For both 712-byte spot loops, the initial 704-byte copy destination
is RSP+0x530, eight bytes into the input snapshot. Ready (slot 7)
at +0x330 reads the final dword of that snapshot at RSP+0x7ec
and spills it to RSP+0x64 at +0x3e8 and +0x3ef. The common output
sequence at +0xaa4 and +0xaa8 reloads this spill and writes RSP+0x524,
708 bytes into the record handed to the consumer at +0xad4.
Pending (slot 6) starts at +0x514. From that entry to this consumer,
there is no direct RSP-relative write to that spill, or direct read
of the corresponding input dword at RSP+0x7e4. The input offset differs
by eight because Pending has a tag at the front and lacks a 16-byte
pair. This is a statement about direct operands. The checker follows
both arms of conditional jumps and treats calls as returning normally.
It does not track aliases, values inherited from earlier iterations or
effects inside callees.

In the two 696-byte perp loops the Pending arm at +0x40b copies the
33-byte field after finish. At +0x7a5..+0x7de the base registers are
RAX = RSP+0x668 and RCX = RSP+0x3b0. Loads at offsets 0x283, 0x293
and 0x2a3 supply 16, 16 and 1 bytes. Stores at 0x28b, 0x29b and 0x2ab
end at output byte 691 inclusive. The output begins at RSP+0x3a8.
There is no direct RSP-relative access reading the four input bytes
at +0x90c or writing the last four output bytes at +0x65c in this arm
before the join at +0x320. The successful bounds check leads to a
696-byte copy from this output and a consumer call at +0x38c.

### Rust comparison and controls

[project.rs](project.rs) keeps the 48-byte Metadata size and starts its
33-byte opaque field at offset 11. The default variant ends there.
The final_word control adds a u32 at 44. Both move Ready as one value.
The split_ready control destructures and rebuilds Ready without that
u32. For perp the probe borrows the 33 bytes over the query, passes
only the side byte to enrichment, moves the Single and Saved variants
whole, uses the plain small array and returns the projected record
directly. Spot keeps the output lifetime and projection used by query.rs.

| Variant | Bytes per body | Raw equal at common offsets, in VA order | Pending reads final dword | Direct final store |
|---|---:|---:|---|---|
| Perp padding | 2678 | 312, 311 | no | no |
| Perp final_word | 2703 | 230, 228 | yes | yes |
| Spot padding | 3234 | 259, 257 | no | yes |
| Spot final_word | 3248 | 318, 318 | yes | yes |
| Spot split_ready | 3209 | 261, 260 | no | no |

The perp padding build emits the same ordered eight instructions for
the 33 bytes at +0x73f, using RSP+0x390 and RSP+0x648 for the two bases.
The final_word control adds a load at +0x458 and a store at +0x7d3.
The spot padding build loads the Ready dword at +0x3db and writes
output at +0xaef. Its spill at RSP+0x24 is reused for R15D on Pending
at +0x61a, a difference from the node. The final_word build instead
moves the Pending dword from RSP+0x694 through RSP+0x4c. The shorter
split_ready object lacks the observed final store entirely. Trailing
padding explains how a dword copy can survive only on Ready while a
shared output store remains. The type is still inferred. The probe
never reads padding in Rust.

[tail.py](tail.py) reads both relative jump tables in every FDE and
reconstructs the Rust destinations from all 17 PC32 addends per body.
The last eight entries use the table base at byte 36. All destinations
are instruction boundaries. The checker follows normal dispatch slots
6 and 7, checks the query, finish and consumer landing pads and finds
the same 19 or 18 large EDX immediates as the target. It does not
equate the cleanup targets, place these tables or match the complete
loops. [tail.json](tail.json) records the offsets, table references,
call-site tables, raw operand checks and differences. [tail.bin](tail.bin)
adds ten complete unequal-length objects (30,144 bytes), zero raw or
placement matches. The 152 corruption checks alter the two dispatch
targets and selected instructions per trace. The additional host
test exercises both variants with distinct pair values, first and
last array bytes, a maximum u64 and a nonzero final_word when present.

Run the query commands above and then

    rustfmt +1.95.0 --edition 2024 --check "$p/project.rs"
    python3 -B "$p/tail.py" >work/flush-tail.log
    diff -u "$p/tail.log" work/flush-tail.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Initial recording used --write. The two-build flags match the tuple
probe with --cfg perp or --cfg spot, adding --cfg final_word for the
explicit field or --cfg split_ready for the spot field-wise control.
Next trace the lifetime of the spot output slot against the array guard
and verify each cleanup entry against an independently compiled drop.

## Which cleanup entries call the same pair release?

The initial comparison used the pair release reached after update.
The cleanup switch also releases a pair for three different variants.
[cleanup.py](cleanup.py) checks the four padding builds from tail.py
against their saved code, relocation records and table data. It extracts
the Inline drop and its exception frame from those same objects.
The two node copies within each venue agree on the following offsets.
Call offsets and addresses are hex.

| Venue | Normal slot | Pointer relative to record | Node call | Destination FDE | Rust cleanup index | Rust call |
|---|---:|---:|---:|---|---:|---:|
| Perp | 4 | 8 | aa7 | 0x5949290..0x594931c | 3 | 9d7 |
| Perp | 6 | 8 | abd | 0x594af20..0x594afac | 5 | 9d7 |
| Perp | 7 | 0 | a91 | 0x59485b0..0x594863c | 6 | a53 |
| Spot | 4 | 8 | bdb | 0x594b2c0..0x594b34c | 4 | c0c |
| Spot | 6 | 8 | c07 | 0x594c490..0x594c51c | 6 | c0c |
| Spot | 7 | 0 | bf1 | 0x594ac40..0x594accc | 7 | c0c |

Slots 4, 6 and 7 correspond to Single, Pending and Ready under the
[journal-tags](../RE-006-i3915-journal-tags/README.md) projection.
The compiled perp selector subtracts 2, selects 7 on borrow and decrements
the result at +0x999 before the range check. This shifts the cleanup
indices by one. The spot candidate uses the normal indices. The comparison
starts at each table entry and takes both sides of the flag test.
It does not establish which sets of flags are reachable during unwind.

With a nonzero flag, all three Rust calls per venue resolve via PLT32
to one Inline drop. Two perp routes already share a call instruction.
All three spot routes converge at one instruction. The node retains
separate calls to separate functions. With a zero flag the first call
instead releases the iterator, at 0x594c310 or 0x594d4d0 in the node and
through an IntoIter of Incoming in the object. The 96 route controls
change the expected argument displacement and direct destination or
remove the corresponding Rust relocation on both paths.

Each of the six existing target drops matches 128/140 bytes before
placement. Applying the four allocator GOTPCREL references with the
previously checked slot at 0x64df4a0 resolves all differences. The
24-byte CIE and 32-byte FDE place exactly in each case. All six
comparisons use just two 140-byte compiler bodies, retained once per
venue in [cleanup.bin](cleanup.bin). [cleanup.json](cleanup.json)
records the reused offsets and separate route instructions, bindings
and frame placements. This validates the shared layout at the callers.
It cannot establish distinct original types, a one-to-one symbol map,
or binary identity of the callers. No additional registration or gate.
The next open question is how the projection creates the extra spot
output slot while all three drop paths share a single call.

Reproduce after tail.py with the same flags as its padding trials

    python3 -B "$p/cleanup.py" >work/flush-cleanup.log
    diff -u "$p/cleanup.log" work/flush-cleanup.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Initial recording used --write. No further source substitutions.

## Does the iterator use the matching input destructor?

The vector arm is input **tag 5**, cleanup **slot 3**. Slot 5
corresponds to Event. [vector.py](vector.py) checks both slots in
each of the four journal FDEs and in another build of the same projection.
The input payload starts eight bytes after the tag. On a zero flag both
arms skip payload release. On a nonzero flag each releases its own
payload and rejoins the same iterator release. These are local paths
through the jump table, without a proof of reachable flag combinations.

| Family | Vector call | Event call | Iterator call | Vector callee | Element callee |
|---|---:|---:|---:|---|---|
| Both node perp | +b30 | +af0 | +ac7 | 0x59480c0..0x5948182 | 0x5b118c0..0x5b11979 |
| Both node spot | +c79 | +c4d | +c11 | 0x594a240..0x594a302 | 0x5b13310..0x5b133c9 |
| Both Rust perp | +a31 | +a47 | +a0b | Vec of Entry | Entry |
| Both Rust spot | +ca0 | +c74 | +c35 | Vec of Entry | Entry |

Call offsets are hex. Event goes to 0x5955290. The Rust perp switch
decrements RAX at +998 and uses indices 2 and 4. The Rust spot switch
uses 3 and 5. Both venues now use the earlier signed-capacity side.rs
with the padding trial from project.rs and export a function returning
the input drop pointer. The build uses three codegen units. Section
references include the object name to distinguish local symbols.

Both 194-byte vector drops call their 185-byte element drop at +30 and
+90, including the second loop on unwind. The same Entry symbol is used
by the exposed input destructor at +1a4 and +40f. Its calls correspond
to those in 0x5947550..0x5947993 and 0x5948db0..0x59491f3. All six
bodies place exactly, including both eight-entry input tables at
0x937188 and 0x9371a8 and the CIE, FDE and exception table bytes.
The absence of an exception table for Entry also agrees. Each vector
has 176 raw-equal positions, each Entry 173, each exposed input 1027.

There is an important limitation to using the exposed input. Both
194-byte iterators (0x594c310..0x594c3d2 and 0x594d4d0..0x594d592)
have 174 raw-equal positions and place with target-assisted bindings.
Their two PLT32 fields at +41 and +90 refer to **another** compiler
symbol. Its body has 1129 bytes, 23 relocations, a 60-byte exception
table and only one direct Entry reference at +124. The exposed body
has 1091 bytes, 21 relocations and a 36-byte exception table. The
checker rejects substituting the exposed symbol for the called one.
Both iterator frames again have four additional trailing zero bytes
and a different length. Placement of their code or the exposed input
cannot establish identity through the iterator.

[vector.json](vector.json) and [vector.bin](vector.bin) retain 14 full
comparisons and 17,448 object bytes. Eight place using only S+A-P on
actual four-byte PC32, PLT32 and GOTPCREL fields with addend -4, with
the destinations from [book-event-release](../RE-006-i3915-book-event-release/README.md).
Table PC32 addends are from the objects. Six extents differ, including
both called input drops and all four journals. Perp has 2686 bytes
against 2883, spot 3245 against 3206. Controls change arguments and
destinations on both flag paths, flip a bit at every placed field,
change a non-field byte, shorten bodies, shift table bindings and
perturb frame addresses. No vector, element, input or iterator is
counted as new coverage. Other callees, data, generic type identity,
original build partition and journal identity remain open.

Reproduce from the same root and pinned inputs as tail.py

    python3 -B "$p/vector.py" >work/flush-vector.log
    diff -u "$p/vector.log" work/flush-vector.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Initial recording used --write. Each venue builds twice using
rustc +1.95.0 --edition=2024 --cfg perp (or spot) --cfg optional
-Copt-level=3 -Coverflow-checks=yes -Crelocation-model=pie
--crate-type=rlib -Ccodegen-units=3 -Cllvm-args=-threads=3 -Csave-temps.
Each trial also runs the two synthetic tests with --test and one test
thread. The exception tables distinguish the two builds of the input drop.
At +123 the called version has no covering entry. Its first of eight
call-site ranges starts at +185. The exposed version has four ranges.
Its +1a4 call leads to +3f5 with action 0, and the cleanup call at
+40f is covered by the range leading to +43d with action 1. The
vector has corresponding pads at +71 and +bc, the iterator at +78
and +bc. The replay rejects extending each covered call one byte
beyond its end. Next test whether separate compilation of Entry and
Incoming preserves the exceptional loop in the called version.

## Restoring both calls through the iterator

[binding.py](binding.py) follows the two iterator relocations to their
actual definition in a six-unit build. Changing the partition alone
makes the selected input body 1483 bytes in both venues. Keep those
six units and use [owned.rs](owned.rs) as a transparent owner for
Detailed and Event in both enums. Its non-inlined destructor drops
exactly its one live field. The separate call boundaries correspond
to +1c3 and +1dd in the target input destructor. They are a compiler
experiment. There is no evidence of original wrapper syntax.

The two iterator references now select a **1091-byte** body even
though expose_input still returns a different symbol. Both Entry
calls and both exception routes have returned. The called definition
and the vector reference the same Entry symbol on all four edges.
For each venue the two journal copies share a vector symbol at slot 3.
Slot 5 resolves to the event wrapper used by the called input destructor. Switching the wrapper bindings or
replacing a table's section reference with the exposed symbol fails.
Each code comparison uses a full FDE and an entire compiler function.
Local symbols include the object and section name. The incoming table
references its defining section, checked during object collection.

Across the same eight helper FDEs, the compiled bodies again place
with 3100/3328 raw-equal bytes and 74 four-byte relocations using the
same known node destinations. The input jump tables and exception
records compare as above, including the two iterator frame length gaps.
The improvement is the call relationship. There is no additional
window credit. The wrappers' identities come from call sites and their
bodies still differ. For Detailed at 0x59545c0..0x595467d, 118 of
189 bytes agree raw, 54 differ outside five RELA fields. For Event at
0x5955290..0x595537f the result is 238 versus 239 with 37 equal
common positions. The order of the first two tests differs in both.
Nested payload release, the tree cursor, external allocator and panic
bindings, both iterator frame lengths, and the four journal bodies
therefore remain open for this build.

[binding.json](binding.json) and [binding.bin](binding.bin) retain 18
comparisons and 19,010 object bytes. Eight place, two equal-length
comparisons have other differences and eight extents differ. Those
counts include two controls and both attempts at each shared wrapper
target. Replay uses the vector.py build options with six codegen units
and no threshold overrides. Both configurations build twice per venue.
Wrapped tests add empty, singleton and three-element release counts
and synthetic Nested and Event payloads. To reproduce after vector.py

    python3 -B "$p/binding.py" >work/flush-binding.log
    diff -u "$p/binding.log" work/flush-binding.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Initial recording used --write. Next check whether separate compilation
of the nested and event payloads preserves this call chain while
restoring the branch order of their individual drops.

## Following both payloads to the recursive child

On base 441d5568df, the four-unit variant of [binding.py](binding.py)
keeps the two incoming drops, their real iterator callers, the vectors
and the Entry calls above. [variant.rs](variant.rs) matches the live
variant before releasing the one owned field. The remaining fields
carry no destructor. Grouping the Detailed owner in a separate module
affects compilation partitioning. These are code generation choices.
No original module structure, wrapper type or source syntax is inferred.

| Shared target FDE | Input from | Object size | Raw equal | Code RELA | CIE / FDE / LSDA bytes |
|---|---|---:|---:|---:|---|
| 0x59545c0..0x595467d | both input drops +1c3 | 189 | 172 | 5 | 32 / 60 / 20 |
| 0x5955290..0x595537f | both input drops +1dd | 239 | 203 | 11 | 32 / 72 / 32 |
| 0x5953470..0x5953599 | 0x59545c0 +31 and +62 | 297 | 264 | 11 | 32 / 104 / 28 |
| 0x5b1e430..0x5b1e559 | both 297-byte bodies +60 and +d0 | 297 | 270 | 9 | 32 / 104 / 28 |

Offsets are hexadecimal and point at the opcode. The two 297-byte
bodies have a different relationship to their child calls. At
0x5953470 both instructions target 0x5b1e430. At 0x5b1e430 they
call the same function recursively. Modeling one recursive Rust type
gives a 297-byte root with two assembler-resolved calls to itself.
That control matches 262 bytes raw but misses eight bytes outside
RELA, offsets +61..+64 and +d1..+d4 inclusive. Those operands cannot
legitimately be redirected by the linker.

The successful model uses separate 168-byte Node and Child types,
both containing Vec<Child> at offset 48. The two root calls now have
PLT32 records to the actual Child section. The child calls itself
without relocations. The verifier checks both decoded self calls in
the unlinked object and the target. Interchanging root and child
bindings fails, as does exchanging the nested and tree destinations.
This establishes a compatible call graph. A single nominal type
compiled in multiple units might also explain the node.

The four new comparisons per build use the same placement rules.
All three Event tree references resolve to a single compiler symbol
placed at the observed 0x5242f10. No tree body comparison is implied.
The two iterator FDEs are now 84 bytes in the objects and target.
All helper CIEs, FDEs and LSDAs compare after the standard placements
with no CFI trimming. The Event object FDEs differ at bytes 4 and 5
of the CIE back-reference across builds. The placed records agree.
The replay also rejects a changed code byte outside RELA and a bad
LSDA header for each shared helper.

[variant.json](variant.json), [variant.bin](variant.bin) and
[variant.log](variant.log) retain 22 full comparisons and 17,828
object bytes. Four journals differ in extent and the two recursive
controls fail. The remaining 16 comparisons place with 4,918 of
5,372 bytes equal raw and 146 four-byte fields. Counting each shared
VA once gives **12 helper FDEs, 4,009 of 4,350 bytes raw, 110 fields,
4,350 bytes placed**. None of these functions is new coverage.
The four journal extents remain unequal. External calls, tree code,
data outside the selected tables, link provenance and whole-component
identity remain unresolved.

Run after vector.py with the same flags except -Ccodegen-units=4.
Both probes build twice per venue. The synthetic tests count active
payload releases over all seven variants. [child.rs](child.rs) adds
layout checks and zero, one and three descendants including a grandchild.
The test-only counters are absent from compared objects.

    p=research/work-items/RE-006-i3915-flush-prefix
    python3 -B "$p/binding.py" --variant >work/flush-variant.log
    diff -u "$p/variant.log" work/flush-variant.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Initial recording added --write. Next test whether keeping the spot
output alive across the metadata projection restores the stack slot
used by the Ready arm without changing these cleanup bindings.
