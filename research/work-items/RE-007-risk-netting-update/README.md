# RE-007 #3916 · Netting position update and writeback

Risk, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT. Based on 828371274967c2a46051f87bd5f1ca0c89ae284c. What survives
a failed update, and when does a successful update notify observers?

## Observations

All addresses are ELF VAs, ends exclusive. The call at 0x447255b in
0x4472010 passes the map and a separate pointer to account +0x48, plus
four pointers via the stack. RE-010-node115-netting-settlement traces
this path from arm 13. The two calls to the arithmetic body come from
the margin check at 0x469bab2 and the writeback at 0x42043b1.

| Complete .eh_frame FDE | Target bytes / instructions | Rust STT_FUNC bytes / instructions |
| --- | ---: | ---: |
| 0x42040f0..0x42044cc | 988 / 215 | 1042 / 215 |
| 0x448bc30..0x448c925 | 3317 / 804 | 3340 / 816 |

Both are **extent mismatches**. No padding, masks, aligned-byte score
or gate change. Only the first is allocated to risk, from the mapped
inventory, its clearinghouse error site and its use in settlement.
RE-001-node115-l1-ownership/members.tsv leaves formal ownership open.
The second is a dependency with six assets Locations and an exchange
source citation. No second allocation or credit for any helper.

* At 0x4204121 the caller requests an entry from 0x3cd25c0. An occupied
  slot supplies its old size at +16 and divisor at +4. On a miss it calls
  0x420adb0, checks the asset partition and row, then inserts via
  0x3708e80 or 0x4546900. The old size and divisor passed downstream
  are zero on insertion. The two paths converge at 0x420434e.
* At 0x4204356..0x4204378 it copies the 64-byte row to a temporary.
  The update receives the temporary and a separate 72-byte output.
  Tag 2 at 0x42043b6 takes 0x42044bf, which references
  l1/src/clearinghouse/clearinghouse.rs line 1537 column 109. This
  precedes every successful row and cash write. No rollback of the
  initial insertion is visible here. Propagation beyond the panic
  boundary is unknown.
* Success writes the four chunks at 0x42043f4..0x4204403, then
  the returned balance at 0x4204407. It calls 0x4206f70 with the
  old and new sizes even when equal. The descriptor pointer at +24
  must be nonzero to call 0x44831a0. The old divisor must be zero
  or differ from the new divisor. The key is copied from the first
  20 bytes of the descriptor.
* The second FDE clears +40 on any nonzero delta and +32 on a sign
  change. The plain path writes size before it can reject the signed
  product. In mode 1, reducing a position uses either a proportional
  f64 share or the signed value. Crossing zero can reopen the remainder.
  New exposure uses the unsigned minimum price for positive deltas
  and maximum for negative deltas. The floor adjustment precedes the
  final zero-size balance fold. The compare at 0x448bea6 can report
  overflow of share minus value separately from the cash subtraction.
  Field names and quantity interpretations follow RE-007-position-update-115.

## Implementation and limits

store.rs imports the repository's L1Map, the RE-004 wave2 leverage
model and the new update.rs. The exported position_slot is a second
entry user to keep the entry operation out of line. Without that caller
the exploratory build inlined the entry path and grew to 1928 bytes.
The chosen build has 14 object operands. store.json binds all 14 to
their target references. The first five calls are direct. The two
notification boundaries use GOT calls in Rust and direct calls in the
target. Their implementations remain external. The default leverage
model uses its existing empty tier stub. Cross mode zeroes the unused
accumulator locally, and the high four bytes of the last word are zero
on construction. The target does not establish those padding values.
Rust also reserves 64 more stack bytes. Both CIEs agree, CFA programs
differ and neither function has an LSDA in either build.

The writeback build reproduces the 409-byte leverage and 277-byte deque
insert helpers outside three and six object relocations, respectively.
Their full raw difference offsets are in offline.log. No further
placement is inferred. The entry and tree insert build to 985 and 250
bytes versus 995 and 315. The integrated update has 3340 bytes. Its
hash differs from the standalone candidate in comparison.json.

The standalone update has 59 object fields and 58 target RIP operands.
The reader checks the final signed four bytes directly because Capstone
5.0.7 reports a two-byte displacement size for four 0x66-prefixed SSE
instructions. There are 22 reports to slot 0x64e4ea8 and two conversion
panics to 0x64df6a0 in both builds. The source has an extra zero-divisor
check and panic. The target uses one more reference to 2^63 at 0x459360.
The role counts do not establish identical scheduling or call placement.
The panic string matches, as do the unrelocated vtable words at 0x648c598.
The formatting method at +24 resolves to 0x43cce10 (293 bytes), versus
41 bytes in the object. Source Locations differ. Report, panic, vtable
method and other linked helper semantics remain open.

## Typed writeback and count update

Follow-up on af2f3f58c4, same ELF and calls. The registered build is now
typed.rs. The first store.rs comparison remains a negative control.
The typed caller is **987 bytes / 213 instructions versus 988 / 215**.
It reserves 0x178 stack bytes versus 0x128, hoists entry loads across
the tag test and assigns different stack slots and registers. No
aligned score or normalization applies. The typed build has seven
direct calls and seven data or GOT fields. typed.json maps all 14 by
role. The first record is the caller and typed.bin is its full object
body. No helper registration or gate change.

The inferred row uses the RE-004 Leverage enum at +0 and a u32 table
id at +56, leaving the last four bytes as padding. Option over the row
and i64 balance fits in 72 bytes. The Rust comparison at symbol +0x2c3
uses the spare discriminant 2, with no separate success flag. The four
writes to the row end at +0x316 and the cash write follows at +0x31a.
The context key copy now precedes the conditional notification.
The model excludes invalid enum values. Its transition adapter converts
to the earlier arithmetic model, then restores only the active fields.
It makes no claim about padding, inactive payloads or the original types.

In this build, the count update at 0x4206f70..0x4207104 reproduces with
real L1Map entry and or_default calls. At 0x4206fe5/0x4206fed those go
to 0x3ccaf90 and 0x3f15db0. The subtraction at 0x420700b is committed
before the second magnitude check at 0x4207020. Consequently a new
i64::MIN with totals enabled reaches the panic after subtracting the
old magnitude. Without totals, the branch at 0x4206fd5 bypasses both
conversions. A changed size with a sink reaches 0x4483500 at 0x4207061
before the caller can publish leverage. This order follows from the
two FDEs. The effect of that size hook on the live book is unresolved.

| Control FDE | Bytes | Raw equal | RELA fields | Role |
| --- | ---: | ---: | ---: | --- |
| 0x3cd25c0 | 995 | 965 | 8 | position entry |
| 0x420adb0 | 409 | 397 | 3 | default leverage |
| 0x4546900 | 277 | 255 | 6 | deque insertion |
| 0x4206f70 | 404 | 361 | 11 | count and optional totals |
| 0x3ccaf90 | 995 | 965 | 8 | totals entry |
| 0x45729b0 | 725 | 689 | 9 | deque wrap copy |
| 0x455cb20 | 284 | 284 | 0 | position search |
| 0x45547e0 | 289 | 289 | 0 | totals search |

The two entry bodies have different search targets and deallocator
offsets. The two edges to wrap copy name one symbol, counted once.
All 4,378 helper bytes reproduce after placing the 45 four-byte
object fields at the listed destinations. The script compares CIE,
CFA, personality, LSDA, sites, types and filters, including the two
entry landing pad tables. It checks the code, fields and frames of
two builds, rejects one mutation per helper byte and rejects two
shifted reads per helper. The saved labels omit LLVM suffixes, Rust symbol hashes and anonymous
data hashes after the two builds compare using full names. No mask covers the
caller, and no operand placement proves the contents of a GOT slot,
Location, vtable or imported routine.

The included L1Map and SignedSz are the foundation and RE-004
implementations. The object-only allocator module comes verbatim from
RE-008-node115-l1map-entry-global-layouts/candidate.rs and requires
external allocator symbols. The test build uses the standard allocator.
The real leverage update source uses the locked indexmap 2.10.0 and
sink dependencies of src/node115-risk-leverage-update. Its 24-byte
adapter rejects zero divisors before entering that implementation.
The 230-byte transition adapter calls update.rs. Neither adapter
reproduces its corresponding FDE. The size hook is a six-byte external
boundary and the quantity alert and default tier lookup remain probes.
Other mismatches include tree insert (321 vs 315), or_default (225 vs
206), and conversion and release helpers listed in offline.log.
Equal lengths on untested nested edges give no identity evidence.

Three tests check row layout and cross/isolated round trips, optional
total updates and saturation, and map sizes 0, 63, 64, 65. The size
hook records leverage before the update. A successful first insertion
changes the aggregate from 15 to 10. Retrying after a rejected insertion
instead hits an existing row and skips the unchanged divisor. These
are local fixtures with a recording size hook. Persistence across an
actual unwind remains unknown.

## Size notification at 0x4483500

Source baseline acdb4330a9. The RE-004-node115-quantity-notification
packet gives the keyed effects. Here size.rs extends the licensed
src/node115-risk-leverage-update/l1 model in a temporary directory so
the two updates use the same private margin routine. size.py changes
the qtys module path and moves the divisor read to the start of margin.
It compiles this probe twice with one codegen unit, separately from the
16-unit typed caller. No existing source or dependency files are edited.

| ELF VA | FDE bytes | Late load | Early load | Raw equal | Equal outside 13 fields |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0x4483500..0x4483860 | 864 | 858 | 864 | 818 | 812 / 812 |
| 0x44831a0..0x44834f3 | 851 | 851 | 851 | 805 | 799 / 799 |

The second row is the already registered risk sibling. The size update
is an unregistered dependency. RE-001-node115-l1-ownership/members.tsv
leaves it open with assets and exchange evidence. Both builds of the
early-load pair agree. The CIEs and CFA programs agree with the ELF,
with no LSDA. Each function calls 0x4717860, 0x47172c0 and 0x3ed2d10,
and uses the report and bounds slots 0x64e4ea8 and 0x64df620.
The 0x4207061 call in the placed count helper selects the size update.
The comparison tests every single-byte edit, including the 52 bytes in
each function's RELA fields. offline.log includes raw bodies, the
late-load control and per-field placements.

At 0x4483692 the helper writes the signed size to +40. It updates
the aggregate at +72 at 0x448377e. The old cost uses the size stored
in this separate index, independently of the old size in the caller.
The size update adds the new cost before subtracting the old. With
aggregate u64::MAX, old cost 10, new cost 4 and a returning report,
the result is u64::MAX minus 10. The sibling leverage update subtracts
first. Tests cover absent keys, unchanged quantity, positive, negative
and zero sizes, overflow and underflow. The alert sink is the locked
model's recording stand-in. Diagnostic effects remain open.

**One shared placement fails.** Both 0x448376c and 0x44837a5 reference
0x648ba68 (impl_ntl.rs line 26), while the sibling uses 0x648ba68 and
0x648bd40 (mod.rs line 833). The same Rust addition Location symbol
would need two target addresses. Both bodies qualify outside relocation
fields and reproduce with individual operand placements, but the pair
does not establish a common link. The script requires this conflict.
Neither the original file paths nor the reporting implementation are
recovered. These comparisons do not link the hook into typed.rs.

## Shared placement for both notifications and their lookups

Follow-up to the preceding control, based on c63211e846. The same operand
conflict is still required in the original build. In the second build,
size uses an inherent checked addition generated beside the subtraction
in impl_ntl. Leverage keeps AddAssign through Add. This is a source
hypothesis. Both 0x448376c and 0x44837a5 now refer to the very same
compiler symbol as 0x44833e5, while 0x448342a uses a separate symbol.
The two STT_FUNC bodies before relocation, field offsets, types, addends
and unwind programs are unchanged. The five size and leverage tests
now run on this second build.

The array in the first model also obscured the hash input. With the
original array and caller set the outer get_mut compiled to 794 bytes
in exploration. The follow-up uses the direct 20-byte hash write from
the RE-002-node115-indexmap-nested-link hypothesis. In outer.rs the
entry and raw lookup callers are compilation aids. They leave the hash
and table search out of line. No target addresses are assigned to these
two aids. A test distinguishes the array hash, checks a direct write
and separates map keys differing only in their last byte.

| Extra control FDE start | Bytes | Raw equal | RELA fields | Role |
| --- | ---: | ---: | ---: | --- |
| 0x4717860 | 205 | 189 | 4 | mutable user lookup |
| 0x4717440 | 363 | 359 | 1 | address hash |
| 0x47172c0 | 371 | 367 | 1 | asset hash |
| 0x3ee6af0 | 300 | 268 | 8 | user table find |
| 0x3ed2d10 | 244 | 212 | 8 | position index |
| 0x45927a0 | 471 | 471 | 0 | shared DefaultHasher write |

These are controls for this build, with no new helper registration.
From each direct call the replay follows the actual object symbol.
The user lookup calls the address hash at 0x47178cc and table find at
0x47178f0. The alternate find at 0x3ee69c0 from the earlier RE-002
study fails. Both hash calls resolve to the same raw-equal function.
The two roots and six dependencies comprise 3,669 bytes in eight
distinct FDEs. One assignment for 17 symbols places all 48 four-byte
fields. The replay checks these eight complete bodies, the frame
records and a second build, including the original unplaced bytes
in offline.log. It rejects one edit per byte after placement and two
shifted reads per dependency. No extrapolation to other callers.

For the second build size.py uses rustc --remap-path-prefix to remove
only the temporary project directory. It follows each Location's own
R_X86_64_64 into the object string section and the ELF's RELATIVE
relocation. Of eight referenced Locations, the file bytes, lengths,
lines and columns agree for 0x648ba68 and 0x648bb70. The module path
agrees at 0x648bd40 but the source line is 89 versus 833. The two
IndexMap paths differ with equal coordinates. The three raw-table
locations show hashbrown 0.15.4 in the locked build versus 0.15.2 in
the ELF and different line numbers. No string-pool placement or
external panic or report implementation follows from this comparison.
This resolves the joint code placement in the comparison object.
The integrated writeback, data identity and size attribution stay open.

## Direct size call in the count build

The two-codegen-unit build in linked.py replaces the size hook and
leverage wrapper in a temporary copy of typed.rs. Both callees are
crate-visible. The notification operators now use the same RE-004
quantity_alert stand-in as the count operation. All ten report calls
use that one symbol and the same GOT slot. The build reuses the typed
allocator and the same locked dependencies. The Address wrapper
preserves all 20 key bytes.

The count instruction at 0x4207061 now calls the compiled size body
directly. The corresponding PLT32 field at count offset 242 resolves
to its defined STT_FUNC. The three full FDEs at 0x4206f70, 0x4483500
and 0x44831a0 place together with 37 fields over 2,119 bytes. Their
frame records agree. This checks the notification edge with the hook
removed. It does not add those bytes again to the standalone build
or check the six lookup dependencies in this separate build.

The enclosing writeback is a negative control. The object calls the
count helper directly but calls leverage through the GOT and checks
the nonzero divisor on that path. It also includes deque growth and
two wrap-copy references. It has 21 fields and 1,168 bytes versus
14 and 988 in the target. The registered 987-byte candidate remains
the closer extent. This integrated variant runs only as a static
two-build comparison. The earlier typed tests retain their hook.

Adding just one more caller of VecDeque::insert for the same element
type brings the integrated store from 1,168 to 995 bytes and 16 fields.
The direct insert_mut field is at offset 524. Growth and wrap_copy
are now out of line. The count, size and leverage bytes, relocation
ranges and frames stay unchanged in this control. It also builds twice.
Neither integrated store comparison uses alignment or receives credit.

## Direct transition and notification calls

Follow-up from 1ef87cd1f7, replayed on c519815c5f. Can one row type
feed both the arithmetic and the notification path without an adapter?
The two-CGU build in connected.py uses apply.rs and transition.rs with
the existing entry, count and notification sources. It removes the
function-pointer use of update_leverage in the harness anchor. The
second deque caller remains. The vacant path tests the outer enum and
constructs the default before moving its payload. All seven calls from
the Rust store are PLT32 references to definitions in this build. The
transition now receives the same 64-byte Position by value, returning
Option over the row and balance. No union or translation wrapper is on
this path. The fixture checks the 72-byte return layout.

**Domain hypothesis.** At 0x420aee1 the target loads the tier word at
+24, compares AL with 20 and zero-extends CL at 0x420aeee. It stores
the result at +4 at 0x420af11. The empty fallback at 0x420af05 is 3.
A low NonZeroU8 with three following bytes and NonZeroU32 divisors in
both leverage variants reproduce this default helper, including the
32-bit load. The checked constructor is optimized away. No unchecked
conversion is needed. These bytes also agree with the earlier u32 model.
The binary does not prove a nonzero tier constraint. A low byte of zero
is outside this model even if the full word is nonzero. The empty tier
lookup is still a stand-in.

**Comparison.** All ten bodies are reached by following object symbols
from store, including the repeated wrap-copy edge counted once. Two
builds agree on their raw bodies, relocations and frame records.
offline.log lists all 14 store fields and 58 transition fields. The
following six controls agree with the target after placing 55 four-byte
RELA operands, with one destination per object symbol. Their frame
records agree too. Every single-byte edit and both one-byte boundary
shifts per helper fail. These 3,530 bytes are existing controls.

| FDE start | Role | Bytes | Raw equal |
| --- | --- | ---: | ---: |
| 0x420adb0 | default | 409 | 397 |
| 0x4546900 | deque insert | 277 | 255 |
| 0x45729b0 | wrap copy | 725 | 689 |
| 0x4206f70 | count | 404 | 361 |
| 0x4483500 | size | 864 | 818 |
| 0x44831a0 | leverage | 851 | 805 |

Four unequal extents remain. No masks or aligned scores apply.

* Store 985 vs 988 bytes, 211 vs 215 instructions. The enum comparison
  now follows the entry call immediately at +0x35. The stack reservation
  falls to 0x168, still 64 bytes too large. At +0x2c2 tag 2 skips
  writeback. The last row store at +0x315 precedes cash at +0x31a.
  The comparison at +0x361 folds the zero sentinel into inequality
  because the current divisor cannot be zero. The target has separate
  tests at 0x420444f and 0x4204454. CFA and register allocation differ.
* Transition 3,480 vs 3,317 bytes, 831 vs 804 instructions. Removing
  the divide panic leaves the same 22 report and two conversion panic
  calls by role. All reports share the notification alert symbol.
  Location roles use the arithmetic operation at each source line.
  Equal counts obscure one extra 128-bit absolute-value mask in Rust
  and a missing reference to 0x459360. The target compares the lower
  and upper limits separately at 0x448bd90 and 0x448bd9a. The source
  compares the magnitude. The closed quantity magnitude fits i64 since
  one of the two nonzero inputs of opposite sign must be positive.
  The whole magnitude can reach 2^63 and stays unsigned.
* Entry 0x3cd25c0 grows to 4,249 vs 995 and tree insertion 0x3708e80 to
  3,805 vs 315. Both have unwind differences. The 16-CGU entry result
  above does not transfer. The alert sink, formatter and Location data
  remain open. No registry or acceptance change.

**Commit effects.** connected_fixture.rs runs the compiled Rust caller,
including both real notification updates. On each of 0, 63, 64 and 65
pre-existing unrelated rows it starts with total u64::MAX and a separate
observer at size +1, leverage 2. Inserting a short of size −2 raises the
margin from 6 to 15. Size adds first, saturating, then subtracts 6.
Leverage then subtracts 15 and adds 10, leaving MAX−11. Reversing the
two notifications would give MAX−4. A rejected price first leaves the
new empty row in the local map. Retrying now hits it, skips leverage,
and leaves MAX−6. No claim about persistence outside this function.

The stream checks 8,758 existing fixtures with mode 0 or 1 and nonzero
divisor against the earlier arithmetic rules and the caller's observed
store order. It compares cash, active row fields and count on 6,071
successes and checks preservation on 2,686 rejections and one conversion
panic. The cross-mode inactive accumulator and four bytes after table
are excluded. Notifications and totals are disabled for this stream.
The 1,386 out-of-domain inputs remain in the earlier raw replay. The
compiled Rust fixtures use the standard allocator and local panic
capture. No captured instruction is executed.

## Default leverage with the resolver present

Follow-up to the direct transition comparison. The independent
[registration study](../RE-007-node115-margin-table-registration/README.md)
supports a nonzero leverage byte for seeded and registered tiers.
The [snapshot study](../RE-007-node115-margin-table-snapshot-load/README.md)
found the JSON nonzero checks but left three other visitor families
open. The narrower domain remains explicit. It does not prove nonzero
leverage for all pre-existing positions.

resolve.py replaces the empty tier lookup in the temporary Rust model.
The built-in construction in tables.rs follows the MIT model in
src/clearinghouse/src/margin_resolver.rs. The same PerpMeta now carries
both the universe and the real ordered maps of 64-byte custom tables.
The first tier supplies the low byte, including when its lower bound
is nonzero. ID 0 supplies an empty built-in table and defaults to 3.
ID 50 already requires a custom table. A missing custom table panics
during construction before insertion. That is distinct from the
rejected arithmetic result after insertion in the preceding experiment.

The 11-CGU comparison builds twice. Each helper is selected by the
relocation of the actual Rust caller. In particular the writeback reaches
the default constructor, whose GOTPCREL field +94 names the compiled
resolver. At 0x420ae0c the target uses slot 0x64e6dc0 with RELATIVE
addend 0x3c43150. In turn the resolver's PLT32 field +221 names the
actual deque search. The target calls 0x4556c50 at 0x3c4322c. Both
helper bodies place in the same build, without a lookup stub or a
separate search wrapper. The 409-byte default and 420-byte resolver
have 397 and 381 equal raw bytes. The 283-byte search is raw equal.

All ten controls (5,081 bytes, 55 fields) place together and have
equal frame records. They comprise the eight in the typed comparison
plus the resolver and its search. All addends are −4 except for +8188
at resolver fields 27 and 359. The latter two reference the state
8192 bytes past the same array symbol used at fields 46 and 337.
The checker rejects one edit at each byte, both one-byte shifts per
body, substitution of the position search, and a state reference
redirected to the table base. No fresh byte credit or gate change.

The other five bodies in this build remain unmatched. Writeback,
tree insertion, transition and size build to 995, 321, 3483 and 867
bytes against 988, 315, 3317 and 864. Leverage has equal length but
37 differences outside its 52 relocation bytes. The two-CGU result
cannot be combined with this build as a single placement. The chosen
CGU count is experimental. Static initializer code, vtable contents,
source Locations, reports, nested dependencies and final linkage remain
open. The local initializer constructs the final maps directly.

resolved_fixture.rs exercises writeback across the three modes. It
covers IDs 0 through 49, absent IDs 50 and u32::MAX, then both custom
IDs with all four combinations of outer and inner deque or tree.
The custom cases use an empty tier map or each first leverage byte
1 through 255 with three following bytes set to 0xff. They check
the 20 cap, mode, divisor, stored table ID, size, count, cash and
isolated balance. These are 6,300 synthetic calls to the reconstructed
Rust only. The fixture disables the optional sink and totals.

## Controls and replay

The target row file is checked instruction by instruction. Every one
of 58 changed update displacements failed destination validation.
The caller rejected 14 displacement edits plus a changed tag and two
inverted branches. The three writeback tests cover layout, rejection
after insertion and on a hit, equal sizes, zero divisors, notification
order, disabled notification and map lengths 0, 63, 64 and 65.

The fixture build substitutes a report sink and tracks successful
initialization separately from the output tag for synthetic mode 2.
It compares the outcome class, balance, all nine mutated fields and
ordered reports against the repository's Python rules on 10,144 cases.
It also checks the 1,405 saved sample digests from the earlier static
interpreter study. The remaining inputs have model comparisons only.
There are 6,861 successes, 3,214 rejections, one conversion panic and
68 Rust divide-by-zero panics. Only for this comparison the last group
maps to the target's divide faults at 0x448c095 or 0x448c146. Panic
payloads in the digest come from the prior rules, not from the Rust
fixture. No captured code is executed or interpreted by this replay.

From the repository root on Linux x86-64 with rustc 1.95.0, Python
3.12, pyelftools and Capstone 5.0.7. The typed replay builds the vendored dependencies offline with Cargo 1.95.0.
Each object comparison builds twice and checks code, fields and frame.

```sh
p=research/work-items/RE-007-risk-netting-update
bash "$p/run.sh" > work/netting-update.log
diff -u "$p/offline.log" work/netting-update.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

To regenerate use `bash "$p/run.sh" --write` followed by
`python3 -B "$p/register.py"` and `make catalogue`.
Next isolate the extra stack copy between the transition result and the committed row, and test the placement of both notifications with the resolver.
