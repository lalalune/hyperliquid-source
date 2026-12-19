# RE-007 #3916 · One side of the child netting margin check

Risk, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 36767cf80db5bc0ce21fd4811fd86efdbba4eaba. MIT. Does a Rust
closure over seven references reproduce the complete helper at 0x469b990?

## Comparison

**Unmatched**. The complete rustc symbol and its FDE are 758 bytes,
175 instructions. The target .eh_frame FDE at ELF VAs
[0x469b990, 0x469bc9f) has 783 bytes and 181 instructions. No byte
alignment, normalization, shared mask or partial credit is applied.
The two builds reproduce the same source bytes, fields and frame.
offline.log retains the raw comparison inputs, references and tests.
records.json associates all 26 object fields with the target instructions
by role, including the reordered error release and product panic.
Each target reference is checked by decoding the field at its own PC.
Changing any one of the 26 displacements fails this check.

## Observations

The pair at 0x4486790 calls the helper at 0x44868a8 and 0x44868b7.
Its captured pointers at +0, +8, +16, +24, +32 and +40 supply the two
20-byte keys, state, asset, quantity, price and mark. The seventh is
unread. The full 32-bit side selects the key. Its low byte controls the
quantity sign. Signed comparisons against -100 at 0x469bb1b and
0x469bb22 feed the XOR, OR and AND of the final byte. A full-word tag 2
short-circuits the check, tag 0 includes the signed delta product, and
tag 1 adds the position accumulator to the second product.

| Target call | Destination | Source boundary |
| --- | --- | --- |
| 0x469b9d6 | 0x4716be0 | lookup at state +0x60 |
| 0x469ba11 | 0x64e6d20 → 0x3beb980 | cross summary with oracle at state +0x148 |
| 0x469ba65 | 0x64e7b48 → 0x42051d0 | copy or initialize a 64-byte position |
| 0x469bab2 | 0x448bc30 | position update with mark on stack |
| 0x469bc19 | 0x46ec470 | release error |
| 0x469bbdb and 0x469bc47 | 0x64e4ea8 → 0x4524e40 | saturation report |

The two saturation sites both cite qtys/impl_ntl.rs line 70. The other
six overflow outcomes are two subtractions with error 196, two additions
with error 195, rejection of the first product and panic on the second.
The target uses JNO for the first product and jumps to rejection on
fallthrough. The source uses JO. The target's error words are written to
rsp+0x30, +0xa0 and +0x150. The build uses one slot at +0x98 and shares
both addition error blocks. Target stack allocation is 456 bytes versus
328. CIE agrees, CFA differs in stack size and epilogue location. Neither
has an LSDA. The target product panic cites position.rs line 204 column
57. The integer conversion panics cite qtys/mod.rs lines 847 and 848.
The two target Result error vtables differ while the source shares one.

The default-state reference has a separate positive control. The object
LazyLock has 128 raw bytes identical to 0x64fda80, with state 3 at
+120. Its offset-zero ABS64 relocation selects the separately compiled
perp_default from RE-004-node115-defaults-and-chain-next/lib.rs.
The target RELATIVE addend is 0x44e9f40. Those **77 bytes match raw**.
Fees already owns the initializer. No additional window is claimed.
offline.log lists both once methods, both error formatting methods and
the other checked dynamic slots. Their implementations remain outside
this experiment.

## Interpretation and limits

The state and account field names are interpretations based on
RE-007-node115-netting-margin, risk-position-family-115 and
RE-007-position-update-115. Only the account balance word at +0x48 is
read here. Cell models possible mark reloads. The fourth explicit
summary parameter is left unspecified because the caller does not
define r8 after lookup. This unlinked object is an ABI probe. Its six
external declarations require compatible implementations, including a
fully initialized update return, before any use. Lookup, update and
release compile to indirect calls where the target calls directly.
The error payload shape, cap contract, exact type identities, source
Locations, vtables and linked helper behavior remain open. The next
step is to recover the error enum's drop layout and split the two
addition failure blocks. No gate change.

## Replay

From the repository root on Linux x86-64 with rustc 1.95.0, Python 3.12,
pyelftools and Capstone 5.0.7. No external Rust dependencies. The tests
link only local fixtures. They cover both sides, side 256, overflow and
panic boundaries, default and minimum-balance accounts and all 2,304
entries of risk-position-family-115/margin-tag-3916/matrix.tsv. No
captured code executes.

```sh
p=research/work-items/RE-007-risk-netting-side
bash "$p/run.sh" > work/netting-side.log
sed -E 's/finished in [0-9.]+s/finished/' work/netting-side.log | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use `bash "$p/run.sh" --write` to reproduce the payloads and
`python3 -B "$p/register.py"` followed by `make catalogue` for registration.

## Release dependency at 0x469bc19

The follow-up in drop.py replaces the opaque discard in a temporary
copy of the caller with checked arithmetic returning the MIT
[112-byte error model](../RE-001-i3925-vaults-error-drop/README.md).
It uses the same vendored dependencies and exports an address-taking
I/O cleanup in the caller's codegen unit. Both rustc builds select
the three destructors through actual relocations in that unit.
The caller's PLT32 field +661 selects its local Error drop. The node's
call at +649 reaches 0x46ec470. The table shows full FDE comparisons.

| Entry | Role | Raw equal | Equal outside RELA | Fields |
| --- | --- | ---: | ---: | ---: |
| 0x46ec470 | Error | 788/842 | 778/778 | 16 |
| 0x46ec7e0 | I/O error | 189/209 | 189/189 | 5 |
| 0x46ee730 | nested enum | 210/226 | 210/210 | 4 |

All 1,277 bytes place together. The verifier checks PC32 table bases,
PLT32 callees, GOTPCREL slots, all 225 table labels and the normalized
CIE, CFI and LSDA. It checks sdallocx's RELATIVE slot and the unwind
PLT binding. All byte edits and both one-byte shifts of each body fail.
Removing only the local I/O address export leaves the caller bytes
unchanged and breaks the called destructor at five non-relocation bytes
(+300, +301, +381, +382, +449). A separately emitted copy can still
match in another unit. Selecting by the call matters here.

The two subtraction overflow branches both write 196. The two addition
branches write 195. Each passes the address of that tag to the shared
release and then returns byte 2. The release indexes 0x7d860c by the
16-bit tag minus 61 for this range. Cells 0x7d8824 and 0x7d8828 both
reach 0x46ec62a, which pops three registers and returns without touching
a payload. The adjacent tag 194 reaches 0x46ec5a9 instead. This resolves
the local cleanup effect on these four rejection paths. It cannot
identify the payload layouts of unrelated errors.

The new caller remains unmatched at 788/783 bytes and 179/181
instructions. scoped.rs narrows the summary and temporary position
lifetimes and uses named Results for the additions. Both callers now
reserve 456 bytes, share the subtraction slot at +0x30 and separate
the additions. The Rust addition tags land at +0xe8 and +0x158 versus
+0xa0 and +0x150. Rust passes the position at +0x30 and the output at
+0xa0 versus +0x110 and +0x30. The epilogue location still differs in
the CFA. The source uses JO for the first product where the target
uses JNO. Its 26 operand associations receive no byte credit. Lookup,
summary, position construction, transition and reporting are still
external declarations here. The three controls are existing windows
including the 0x42320d0 twin. No new registration or acceptance change.

Replay from the repository root on the same Linux host with Rust
1.95.0, GNU ar, taskset and the Python dependencies above. The three
builds compile Rust only. drop.log retains code and relocation results.

```sh
p=research/work-items/RE-007-risk-netting-side
cpus=$(python3 -c 'import os; print(",".join(map(str,sorted(os.sched_getaffinity(0))[:4])))')
taskset -c "$cpus" python3 -B "$p/drop.py" > work/netting-side-drop.log
diff -u "$p/drop.log" work/netting-side-drop.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## All three direct calls in one build

joined.rs combines the error experiment with the [typed position
transition](../RE-007-risk-netting-update/transition.rs) and a real
IndexMap lookup. The account map starts at +0x60 in the model. Twenty
opaque words separate it from the oracle at +0x148. Keys write their
20 bytes directly to the hasher. At 0x4716bf8 the one-row case checks
the two fragments at bucket offsets +128 and +144. The indexed path
uses a 152-byte stride at 0x4716c89. This fits the 120-byte account
layout plus the hash, key and padding. The extra raw lookup, entry
and integer-key callers are codegen probes only.

The build repeats with 16 codegen units and ThinLTO. The verifier
follows the three PLT32 edges from the compiled caller. It resolves
section symbols in their own unit and requires a unique definition
of each reference across units. Fields are offsets within the bodies.

| Role | Object field | Target field | Target VA |
| --- | ---: | ---: | ---: |
| Account lookup | 71 | 71 | 0x4716be0 |
| Position transition | 291 | 291 | 0x448bc30 |
| Cleanup | 649 | 650 | 0x46ec470 |

Together with the three cleanup functions above the following four
dependencies place in this archive. The 2,641 bytes have 38 relocation
fields and equal normalized frames. Each one-byte edit, both shifts
and substituting the notification lookup's search at 0x3ee6af0 fail.
These are existing controls. There is no additional coverage credit.

| Entry | Role | Raw equal | Fields |
| --- | --- | ---: | ---: |
| 0x4716be0 | get | 200/214 | 4 |
| 0x4717440 | hash | 359/363 | 1 |
| 0x3ee6740 | find | 284/316 | 8 |
| 0x45927a0 | hasher write | 471/471 | 0 |

The comparison uses two existing locked dependency sets. All nine
symbols have identical unplaced code, field layouts and unwind records
in both. Panic Location data distinguishes the builds. At 0x6493b30
IndexMap 2.10.0 agrees with line 762, while 2.7.1 gives 716. At
0x647a958, 0x647a970 and 0x647a940 hashbrown 0.15.2 agrees with lines
89, 1886 and 88, while 0.15.4 gives 91, 1919 and 90. The core Location
at 0x647a850 agrees at line 59 in both. All five columns agree and
every file path differs. Neither dependency set explains all five
records. This does not establish an original lockfile.

The caller has the target's 181 instructions, 26 fields and 456-byte
allocation but still differs at 776/783 bytes. The transition has 58
fields and 3,491/3,317 bytes. Both comparisons are unmasked and
uncredited. The nonzero divisor restriction still applies. Mark bits
are passed as the unsigned cap and signed for the two products.
Summary, position construction, reporting, vtables, source data and
final linkage remain open. The replay only inspects compiled objects.

```sh
p=research/work-items/RE-007-risk-netting-side
cpus=$(python3 -c 'import os; print(",".join(map(str,sorted(os.sched_getaffinity(0))[:4])))')
taskset -c "$cpus" python3 -B "$p/joined.py" > work/netting-side-joined.log
diff -u "$p/joined.log" work/netting-side-joined.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Position lookup in the same archive as the side check

Base 2160c30d7d23786f193476dd8e3449b53060210c. The reader experiment
replaces the external position declaration in joined.rs. Does the real
account lookup still place when a miss can initialize leverage from the
resolved tier table and the resulting position flows into the transition?

The call at 0x469ba65 has object field +215 and uses 0x64e7b48. Its
RELATIVE addend selects 0x42051d0. The account map of positions now
starts at account +0, the balance remains at +72 and metadata occupies
the 96 bytes before the accounts. The reader copies a hit. A miss
constructs the row inside the lookup closure and clears four words
at +24 after fetching the table id. Words one and two (zero based)
are the transition's funding pair. These names and the nonzero
leverage type are hypotheses. The layout assertions apply to the
compiled model.

All ranges below are complete ELF VA FDEs with exclusive ends.
The two direct calls from 0x42051d0 are at +187 and +248. The
indirect call at 0x420ae0c uses 0x64e6dc0. The custom table search
at 0x3c4322c reaches a different VecDeque specialization.

| Range | Role | Raw equal | Placed | Fields |
| --- | --- | ---: | ---: | ---: |
| 0x42051d0..0x420536a | Position | 397 | 410 | 4 |
| 0x455cb20..0x455cc3c | Position search | 284 | 284 | 0 |
| 0x420adb0..0x420af49 | Default leverage | 397 | 409 | 3 |
| 0x3c43150..0x3c432f4 | Margin table | 381 | 420 | 10 |
| 0x4556c50..0x4556d6b | Table search | 283 | 283 | 0 |
| 0x44e9f40..0x44e9f8d | Empty account initializer | 77 | 77 | 0 |

reader.py specializes the MIT defaults model and uses the existing
resolve.py tier model from RE-007-risk-netting-update. Only the temporary
resolver receives an explicit unmangled export to preserve the GOT call.
The initializer is selected via the ABS64 relocation in the caller's
128-byte LazyLock. Those unrelocated data bytes also agree. The only
frame normalization in these six bodies is the initializer's all-NOP
CFA program (eight zero bytes in the object, four in the target).
reader.log preserves both byte streams, the fields and their bindings.
Each individual low-bit edit and either one-byte shift fails placement.
Swapping the two searches or using the resolver VA in place of its GOT
slot also fails. PC-relative fields use the exact RELA addends, including
8188 for the two table state references.

With the seven helpers above, 13 distinct bodies in one archive place
over 4,524 bytes and 55 fields. The two builds and alternate dependency
control cover 15 symbols including the two remaining mismatches.
0x469b990 stays 776/783 and 0x448bc30 stays 3491/3317. Neither gets a
mask. This joins existing comparisons without additional registrations.
Panic data, vtables, built-in table contents and initializer, zero
divisors, the summary, alerts and final linkage remain unresolved.
Next check which account and tier branches survive the side predicate
with this shared model. No gate change.

Use the same Linux environment and locked dependencies as joined.py.

```sh
p=research/work-items/RE-007-risk-netting-side
cpus=$(python3 -c 'import os; print(",".join(map(str,sorted(os.sched_getaffinity(0))[:4])))')
taskset -c "$cpus" python3 -B "$p/reader.py" > work/netting-reader.log
diff -u "$p/reader.log" work/netting-reader.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

### Side verdicts with the position dependency

path.py compiles the generated model as a separate fixture. It supplies
a cross summary and counts saturation alerts. Only this Rust model
runs. The expected answers use the two existing target-derived rule
lists in tools/risk_position_family115.py and tools/risk_position_update115.py.
The first pass through spec_test stops at the tag 2 sentinel or an
earlier exit. The recorded arguments feed spec_run. On success the
returned mode, accumulator, size and cash replace the sentinel and
spec_test computes the verdict. No target instruction is executed or
emulated here.

The 15,883 inputs include a missing account, a single empty account,
and two-key maps with a wrapped 64-entry deque or a multi-level tree.
Both hit paths deliberately lack metadata. The Rust fixture reports
7,911 true, 7,882 false, 48 rejected and 42 caught panics. The result
and alert count agree in every case. Panic identity and report payloads
are outside this check. The model restricts divisors to nonzero values
and uses built-in ids 1, 3, 20, 21 and 49 for new positions.

The control that removes the leverage cap of 20 survives all the
ordinary verdicts. With balance i64::MIN + 5, summary (-99, 0),
isolated id 49, quantity 2, side 0 and price and mark both 100, the
first fee is 10 instead of 4. Subtracting 10 saturates. Both paths
subsequently saturate on the price debit and return true. The two
alerts distinguish the capped model from the single uncapped alert.
This is a consequence of the combined models under supplied summary
values. Reachability of those values in the full node is unknown.

path.log includes both stream hashes and the first disagreement per
mutation. Zeroing the existing size and accumulator changes 2,318
results. Flipping on the full side word changes 2,378. Substituting
zero for -100 changes 4,206. Removing the XOR bypass changes 290.
The next byte question is why the tag tests at +0x152 and +0x177
of 0x469b990 use the entire word where the typed build tests bit 0.

```sh
p=research/work-items/RE-007-risk-netting-side
python3 -B "$p/path.py" > work/netting-path.log
diff -u "$p/path.log" work/netting-path.log
```

## Why the two signed conversions need separate vtables

Follow-up on 6f264dc03c. Both failure sites in 0x469b990 unwrap a
Result with a 43-byte message and a zero-sized, align-one error.
The two messages are byte-identical. The two unrelocated 32-byte
Debug vtables are also byte-identical. Their offset +24 dynamic
relocations select different complete FDEs.

| Input | Sign branch | Failure block | Vtable | Method | Raw | Placed |
| --- | --- | --- | --- | --- | ---: | ---: |
| Margin | 0x469ba1f | 0x469bc55 | 0x6493768 | 0x4592980..0x4592aa3 | 247 | 291 |
| Quantity | 0x469ba75 | 0x469bc7a | 0x6484120 | 0x41d5100..0x41d5225 | 263 | 293 |
| Unit formatter | | | | 0x46dc890..0x46dc8a5 | 13 | 21 |

convert.rs exercises the same u64 to i64 conversion in two modules.
The compiled sign branch returns the input up to i64::MAX and takes
the error path from 2^63. These two probe entries have identical
47-byte unplaced code. Neither is a target function comparison.
Their local ABS64 records name the same mangled TryFromIntError
Debug method in **different objects**. Following each definition in
its own codegen unit reproduces both target selections at once.
Merging by symbol name would lose one of them.

The quantity formatter calls 0x46dc890 twice. That body passes the
two bytes `()` at 0x7d9d45 to Formatter::pad via 0x64df720.
The margin formatter supplies that literal and calls through the
same slot directly. Its 0x64e00a0 slot and the first method of
the shared 48-byte PadAdapter table at 0x64078f8 both resolve to
0x1686bd0. convert.log records the matching literal and table bytes,
the adapter's three ABS64 roles, target RELATIVE addends and all 21
four-byte instruction fields with addend -4. No other masking applies.
Both builds agree, including the frame records. All three CIE and
CFA programs match, as do the parsed exception records. Changing one
bit per byte, shifting either boundary by one or swapping the vtable
methods fails. Reducing the ThinLTO import instruction limit from
180 to 140 changes only the margin formatter's extent among the two
methods, from 291 to 304 bytes.

This explains a plausible compiler mechanism. The original flags and
module boundaries are unknown. The two-unit probe is separate from
reader.py, whose caller still uses a single vtable. The Location
values differ from qtys/mod.rs 847:1 and 848:1. This leaves the
caller, adapter methods, pad, panic implementation and final linkage
open. All three helper windows already exist in foundation. No new
registration or gate change. Next recover both vtable choices in the
actual caller without losing the position and lookup matches.

```sh
p=research/work-items/RE-007-risk-netting-side
cpus=$(python3 -c 'import os; print(",".join(map(str,sorted(os.sched_getaffinity(0))[:4])))')
taskset -c "$cpus" python3 -B "$p/convert.py" > work/netting-convert.log
diff -u "$p/convert.log" work/netting-convert.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Following the conversion vtables from one archive

RE-007 #3916, base 19ef4f833e, same Linux x86-64 #115 digest above.
Can the actual connected side and transition select the three Debug
bodies in one compilation? The separate two-module probe did not
establish which objects the side could reach.

### Build and observations

link.py compiles convert.rs with its quantity module public as a
two-unit rlib, then builds the reader.rs experiment against it with
ThinLTO and an import limit of 180. The two unsigned inputs now pass
through those conversions. The scratch source path is remapped to
`netting` for the rlib because it changes LLVM promotion suffixes.
This is a code generation experiment. The original crate graph,
names, flags and source locations remain unknown.

Both conversions inline. The caller object's PC32 references name
undefined symbols for the messages, vtables and Locations. Each
resolves to a hidden definition in the corresponding conversion
unit. The four fields of each inlined failure path agree with the
out-of-line conversion after translating their offsets. The two
+24 ABS64 targets share the same base name and have distinct LLVM
suffixes. The transition's two failures instead use one local table
and an unpromoted method. The observed target addresses are ELF VAs.

| Failure site | Table | Method | Method length | Raw equal |
| --- | --- | --- | ---: | ---: |
| 0x469bc55 | 0x6493768 | 0x4592980 | 291 | 247 |
| 0x469bc7a | 0x6484120 | 0x41d5100 | 293 | 263 |
| 0x448c152 and 0x448c900 | 0x648c598 | 0x43cce10 | 293 | 263 |

The two transition blocks at object offsets +0x5b5 and +0xd7e each
reproduce 37 bytes after placement of three PC32 fields and one
GOTPCREL field, all four bytes wide with addend -4. The pointers
select the same 43-byte message at 0x7d3212 and panic slot at
0x64df6a0. The Locations at 0x648ba38 and 0x648b9f0 resolve to
qtys/mod.rs lines 847 and 848, column 1. The source coordinates
differ. These block comparisons earn no window credit.

The two 293-byte functions have equal unplaced code. Their first
literal addresses differ (0x7c805b and 0x7d0528). Both call the same
0x46dc890 twice in the target. The archive references two different
Rust symbols here. Each definition reproduces that 21-byte FDE
after placement. Counting the target once leaves 17 existing helper
addresses, 5,422 bytes, 5,106 raw-equal bytes and 84 relocation
fields in this experiment. link.log records the four formatter
comparisons, including the second placement of the unit helper.
The script reproduces the caller, transition and 13 earlier helper
records verbatim from reader.log and checks their transcript hash.
The prior unwind caveat for 0x44e9f40 still applies.

### Controls and limitations

Both builds agree on selected code, relocations and frames. The
existing per-byte corruption, one-byte boundary shifts and wrong
edge checks run on the connected build. Changing only the rlib
crate name to `amounts` leaves the 776 caller bytes unchanged and
reverses the two formatter sizes. Either binding then fails the
target extent check. Raw caller bytes alone cannot select the right
methods. These results establish possible bindings, with no claim
of linker folding, identical data layout or complete helper closure.
The caller remains 776 versus 783 bytes and the transition 3,491
versus 3,317. No masks span either mismatch. No registration or
gate change. Next resolve the full-word tag tests and the backward
overflow rejection path at 0x469bb51.

```sh
p=research/work-items/RE-007-risk-netting-side
cpus=$(python3 -c 'import os; print(",".join(map(str,sorted(os.sched_getaffinity(0))[:4])))')
taskset -c "$cpus" python3 -B "$p/link.py" > work/netting-link.log
diff -u "$p/link.log" work/netting-link.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Which conversion implements the isolated close share?

RE-007 #3916 follow-up to 9180c7c51e. Same authenticated Linux x86-64
#115 target. The call at 0x469bab2 reaches the 0x448bc30 transition
(FDE [0x448bc30, 0x448c925)). This separate reader.py build replaces
only the allocation function in the temporary transition source. The
old 3,491-byte reader and the connected formatter experiment remain
reproducible. **The new full transition is unmatched** at 3,494 versus
3,317 bytes. share.log contains both complete byte strings.

### Observed control flow

Within the positive-equity close path, DIVSD at 0x448bd57 precedes
MULSD at 0x448bd5b. The dividend and multiplier convert as signed
64-bit values. PUNPCKLDQ and SUBPD with the two vectors at 0x451210
and 0x450170 construct the unsigned denominator from its two halves.
The ratio uses binary64 and rounds before multiplication.

The magnitude-bit comparison against 0x7fefffffffffffff sends
nonfinite values to 0x448be60 with a zero input. Both strict JA
branches at 0x448bd94 and 0x448bda2 reach the MAXSD/MINSD pair
starting at 0x448be50. The endpoints are -2^63 and +2^63. The
positive endpoint reuses the very same constant at 0x459360 in
both the test and the clamp. CVTTSD2SI truncates toward zero.
The comparison against the binary64 predecessor of +2^63 at
0x458e50 selects i64::MAX above that predecessor. Equality with
+2^63 therefore bypasses the clamp and still saturates. The final
ordered test selects zero for unordered input.

### Comparison and controls

share.rs uses a borrowed out-of-range value and distinguishes
nonfinite input. This source choice reproduces the two strict
branches and shared successor. The previous reader built an ANDPD
and a single unsigned comparison. The type of the original checked
result remains unknown. The table is diagnostic only.

| ELF VA span | Object offsets | Raw equal | Length |
| --- | --- | ---: | ---: |
| [0x448bd29, 0x448bdb1) | [0xff, 0x187) | 112 | 136 |
| [0x448be50, 0x448be7b) | [0x208, 0x233) | 34 | 43 |

Six four-byte PC32 operands with addend -4 account for 24 differing
bytes. Four internal branches differ by one byte each because the
two spans are 30 bytes farther apart in the ELF. The remaining five
bytes select different registers for the part, accumulator and signed
limit. share.py checks the actual successors, constants and register
operands separately. No shared mask, matched window, registration
or gate credit. Two builds agree on the transition body, references
and frame. A one-bit edit at each of the 179 positions fails.

The standalone Rust probe uses the same allocation function. The
reference rounds the integer operands, quotient and product separately
to binary64 under round-to-nearest ties-to-even, using exact rational
arithmetic between roundings. Across 1,482 inputs with positive part
at most whole, multiplying before division differs 22 times. Exact
integer-ratio truncation differs 599 times. Nearest and floor instead
of truncation differ 204 and 209 times. For example -3 times one half
produces -1. The 12 additional zero-denominator and oversized-part
controls probe the helper in isolation. They are outside the observed
close domain. These are arithmetic checks, without captured execution
or a claim that every input arises in a reachable account state.

```sh
p=research/work-items/RE-007-risk-netting-side
taskset -c 0-3 python3 -B "$p/share.py" > work/netting-share.log
diff -u "$p/share.log" work/netting-share.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The surrounding transition still needs register allocation, layout,
report sites, panic data and unwind comparison. Next resolve why the
target's zero-delta copy sits between these spans at 0x448bdb1.

## Zero delta in the full 0x448bc30 transition

RE-007 #3916, base 7bb31d2acb, same Linux x86-64 node #115 and digest.
The new close.rs variant uses the share.rs allocation, borrows the
leverage divisor until the opening calculation, returns immediately
on zero delta, and joins the two nonzero arms at the final return.
It compares direction before selecting the capped price. For positive
delta it selects cap when cap is smaller. For negative delta it selects
cap when cap is at least price. The equality choice has no effect on
the numeric result. Original source structure is unknown.

The new object has a complete 3,333-byte symbol and FDE with 58 fields.
The previous share.rs experiment had 3,494 bytes. The #115 FDE still
has 3,317. The caller remains 776 versus 783. This is a separate
reader build, without the two-unit conversion experiment.

### Static path and unwind

The taken JE at 0x448bc41 follows TEST RCX,RCX. At 0x448bdb1 four
vector loads precede four stores of the complete 64-byte input record.
The store at 0x448bdd5 copies R8 to output +64. No report, price check,
funding reset or floor adjustment intervenes. The JMP at 0x448bdd9
reaches the shared epilogue at 0x448c573, which returns RDI in RAX.

| ELF VA start | Object offset | Bytes | Raw equal |
| --- | ---: | ---: | ---: |
| 0x448bc30 | 0 | 23 | 23 |
| 0x448bdb1 | 0x181 | 45 | 43 |
| 0x448c573 | 0x68f | 18 | 18 |

Only two bytes of the internal JMP distance differ. flat.py checks
the actual successors, without treating the JMP as a relocation.
One-bit corruption at each of the 86 path positions is rejected.
The CIE matches and both FDEs lack an LSDA. The same six pushes and
72-byte stack allocation give a CFA offset of 128. The two
DW_CFA_advance_loc2 operands reach +0x696 and +0x94a respectively,
just after ADD RSP,0x48. Restore programs agree, followed by six and
two DW_CFA_nop bytes. The FDE ranges and encoded programs differ.

The first 430 bytes of the function have 390 raw equal positions.
flat.log retains both whole bodies, four PC32 constants and every
branch in that prefix. A MOV and JO exchange order near +0x2d.
Other differences in that prefix are the four unresolved constant
displacements and internal branch distances. Later branches have
different layout and their destinations are checked for instruction
boundaries only. Agreement on the zero path cannot establish the
nonzero continuations. These diagnostics overlap share.log and give
no additional window or gate credit.

### Controls

A source-only probe checks both leverage variants, two nonzero
divisors, signed size and balance extremes and distinct record fields.
With zero delta all 90 rows preserve the typed fields and balance
even at maximum price, cap and floor. It does not inspect Rust padding.
Positive delta at that price returns None, and negative delta at zero
price changes the size. The existing 15,883-case composed-rule check
also reproduces path.log including its five negative controls. It
still supplies the cross summary and excludes zero divisors.
Two archive builds agree on code, fields and frame. Run from the root.

```sh
p=research/work-items/RE-007-risk-netting-side
taskset -c 0-3 python3 -B "$p/flat.py" > work/netting-flat.log
diff -u "$p/flat.log" work/netting-flat.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Next compare the zero initial size edge at +0x69. The object branches
to +0x21d whereas #115 branches to +0x8c7. The resulting opening
calculation and its error exits are still unresolved.

## RE-007 #3916 · Where the 24 overflow reports go

Reference def114e978adc02df0d29cac994c5baefd38d1a0. Same Linux x86-64
node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses. This experiment replaces both external alert
sinks in the flat build with the locked node115-overflow-event crate.
It uses the reader conversion path, without the separate convert rlib.
The #115 recorder comparison in RE-001-node115-overflow-event-identity
and the leaf observation in RE-001-i11391-w13n46-leaf-frame are prior
work. The question here is whether the two risk bodies select that
recorder, its specific lazy initializer and both Once methods together.

### Observed edges and data

The same archive still produces the entire object bodies in reader.log
for 0x469b990 (776 vs 783) and flat.log for 0x448bc30 (3333 vs 3317).
events.log pairs overflow branches by arithmetic role. For each pair
events.py follows the taken edge or JNO fallthrough to the first call
and checks the zero kind and the RIP-relative Location reaching RSI.
The plain size edge at +0x1b1 uses JNE after testing BPL. The two calls
at 0x469bbdb and 0x469bc47 and all 22 transition calls select one
GOTPCREL symbol in Rust and slot 0x64e4ea8 in #115. Its RELATIVE
addend is 0x4524e40. All 192 one-byte displacement edits across the
24 LEA and call pairs fail. Report order in the file differs, e.g.
the floor subtraction blocks precede the payment block in Rust.

The target has five Location addresses but only four file/line pairs.
0x64935f8 and 0x648ba50 have identical 24-byte records and the same
file pointer 0x43df4b after relocation (impl_ntl.rs line 70 column 1).
The others are impl_sz.rs line 39 and mod.rs lines 832 and 834. The
four events.rs sites preserve that grouping with different source
paths, lines and columns. This is a role comparison only.

| ELF FDE start | Selected by | Extent | Raw equal | RELA fields |
| --- | --- | ---: | ---: | ---: |
| 0x4524e40 | 24 reports | 369 | 265 | 26 |
| 0x452bb30 | 0x64fdb00 | 22 | 22 | 0 |
| 0x452bad0 | 0x648f290 + 24 | 87 | 75 | 3 |
| 0x45299d0 | 0x648f290 + 32 | 87 | 75 | 3 |

Each full STT_FUNC matches after applying the recorded PC32, PLT32
and GOTPCREL relocations at the indicated VA. No other masks. The
comparison also checks the object frame against the target including
CFA program, CIE, personality, LSDA and decoded call sites. Both byte
boundary shifts and a bit flip at each placed byte fail. The two
87-byte methods have identical object code and fields, with distinct
dynamic pointer destinations and different placed bytes. Count that
implementation once. These are dependency checks, no new risk window.

The recorder references a single static at 0x64fdb00 with offsets
0, 1, 8 and 40. All 48 initial bytes and the sole ABS64 at offset
zero agree with the target data and RELATIVE pointer. Its referenced
22-byte body writes five words [0,0,8,0,0] and returns RDI. This
identifies a concrete owner for the earlier unassigned leaf in this
build, the initializer of the recorder's LazyLock holding the lock
and empty adaptive map. The 40-byte Once vtable has two ABS64 fields
and agrees before relocation. Its shim and closure both use Location
0x648f2d0 and slots 0x64df830 and 0x64dffd0. The original type names
and build graph remain unknown.

### Reproduction and limits

From repository root with the flat.py environment and rustc 1.95.0.
events.log records both locked dependency builds plus the recorder
build, unplaced and raw target helper bytes, and all placements.
The recorder's outgoing map insertion at 0x3cded00 is still 1187 vs
1177 bytes. The two risk extents still differ. The recorder's internal
Location files, downstream locks, panic paths, cross summary and final
linkage remain open. No gate change. Next test which site survives
when multiple operations report within the same transition.

```sh
p=research/work-items/RE-007-risk-netting-side
taskset -c 0-3 python3 -B "$p/events.py" > work/netting-events.log
diff -u "$p/events.log" work/netting-events.log
cargo +1.95.0 test -j 4 --offline --locked --manifest-path src/node115-overflow-event/Cargo.toml --target-dir work/netting-side-event-tests
python3 -m pytest -q tests/test_risk_position_update115.py -k 'digest_is_checked or function_bounds or bounds_refuse or external_slots or location'
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## RE-007 #3916 · Retained overflow site after a rejected update

Reference c23d55410e. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This follows the 24 report edges above in a separate executable built
from the independent Rust sources. Only that executable runs. The
target supplies static branch, operand, layout and Location evidence.
The expected traces come from risk_position_update115.spec_run and
risk_position_family115.spec_test. path.py now optionally returns the
ordered sites by inserting the transition reports at the caller's
`next` event. Its original count check still reproduces path.log.

### Ordering evidence

At 0x469bbdb a gap overflow reports impl_ntl.rs line 70 before the
0x469bab2 transition call in control flow. With a plain position at
i64::MAX and delta 2, the size checks report at 0x448bf39 and then
0x448bf90 via the saved overflow bit. At 0x448bfa5 the updated size
is stored before the signed price test at 0x448bfa9. A negative price
thus rejects the update after both reports. The preceding static
comparison identifies the same recorder for all three calls. It
receives kind zero, even though the file and line change.

In the compiled model, summary value i64::MIN, margin 1, balance 0,
price −1 and mark 0 yield verdict 2, with ordered site addresses
0x64935f8, 0x648ba08, 0x648b9d8 by role. Price 0 instead gives
verdict 0 and the same trace. A zero-delta update after a rejection
preserves the last Site. The typed isolated case starting at zero
size and maximum accumulator reports 0x648b9c0 on the fee addition
before rejecting payment at a negative price. The next case's
quotient conversion panic leaves that Site intact. These are model
observations under a returning recorder, with no intervening reset
or concurrent writer.

### Controls and bounds

retained.rs reads the recorder after each call and at completion.
The four synthetic source lines 60, 64, 68, 72 map to the four
file/line groups in events.py. A repeated identical Site cannot
distinguish the two notional Location addresses. A separate kind 10
record survives the kind zero updates, then reset clears both in the
transition probe. Recompiling with both size reports sent to line
68 preserves the outcome and all successful fields on the first
three inputs. It changes the rejection trace from [68,64] to [68,68]
and the subsequent retained line from 64 to 68.

* 43,644 typed transitions include six ordered cases, named and grid
  fixtures, and vectors from five consecutive seeds starting at
  0x5eed115. After filtering for modes 0 and 1 and nonzero divisors,
  29,826 succeed, 13,816 reject and two panic. Of the 3,700 reports,
  1,289 use the size-change site. In 604 rejections the final Site
  differs from its value before the call. The other control counts
  in retained.log are counterfactual differences from the rule stream.
* 15,913 composed cases include the previous 15,883 plus five boundary
  inputs for each of two map representations and side words 0, 1 and
  256. The same rule comparison checks the verdict, ordered reports
  and retained line. The cross summary is supplied by the fixture.

The probe compares typed successful results, excluding padding,
the unused cross accumulator and the upper four bytes of the table
word. Rejection compares the outcome and reports only. This supplies
no byte credit, panic payload equivalence, zero-divisor behavior or
concurrency claim. The adaptive insertion, both caller extents and
identity gate remain open. Next compare the payment subtraction and
size changes after +0x4a1 in 0x448bc30.

```sh
p=research/work-items/RE-007-risk-netting-side
taskset -c 0-3 python3 -B "$p/retained.py" > work/netting-retained.log
diff -u "$p/retained.log" work/netting-retained.log
taskset -c 0-3 python3 -B "$p/path.py" > work/netting-path.log
diff -u "$p/path.log" work/netting-path.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

### Price selection and rejection after the fee report

price.py checks the actual instructions for the initial zero-size
edge at +0x69 against the freshly verified events.py comparison's
flat.log bytes. The object goes to +0x21d then +0x429 and tests
whether SETG(delta) equals SETAE(cap, price) using XOR and CMOVE.
The target goes to +0x8c7 and uses JG, JB and JBE. For positive
delta and equal cap and price the register source differs. The
object selects price while the target keeps cap. Both select the
unsigned minimum for positive delta and maximum for negative delta.

| ELF start | Object offset | Operation | Raw equal |
| --- | --- | --- | ---: |
| 0x448c062 | +0x445 | reject high bit, multiply, choose division width, wide division | 54 / 63 |
| 0x448c144 | +0x576 | narrow division and sign check | 13 / 14 |
| 0x448c0c4 | +0x4a7 | payment price and product checks | 17 / 19 |

These local diagnostics use no masks. The differences are branch
distances and the saved price register R12 in #115 versus R15 in
Rust. Both widths lead to the accumulator addition on a fitting
quotient. On overflow the edges at +0x47b in #115 and +0x491 in
Rust reach the fee report in events.log. Both continuations reload
the price, write the accumulator and subtract the fee from cash.
Without a second overflow, the target JNO at +0x5b3 goes to +0x494.
The signed price rejection at +0x497 now tests the original price.
That branch and product overflow at +0x4a1 both reach the tag 2
store at +0x619. Twelve branch inversions fail validation. This
check stops before the later payment subtraction. It does not
establish full paths through the panic blocks or a second overflow.

## RE-007 #3916 · Payment and settlement after a fitting quotient

Base 4256faeeeac8c06b8a7f2495579fb0d22bb2666e. Same Linux x86-64
node #115 and digest as above. Can a different register allocation,
report spill order and flat-position test preserve the updates on
**both** sides of every remaining overflow branch?

### Evidence

The caller at 0x469bab2 enters the 0x448bc30..0x448c925 FDE.
After either width of unsigned division and a successful signed
conversion, price.py reaches +0x471 (0x448c0a1), or +0x484 in
the Rust symbol. The inputs at that cut are the quotient in RAX,
the signed capped product in R14, the original price in R12 (Rust
R15), remaining size change in RCX, old size in RBX, cash in R8,
floor in R9, position in RSI and return storage in RDI. These
roles are inferred from the instructions in flat.log. In particular
RDX at this point contains a dead division remainder.

* Both paths write the accumulator at position +8 before testing
  the original payment price. The target can reach 0x448c249
  after reporting both the fee addition at 0x448c1b4 and cash
  subtraction at 0x448c223. All eight rejection paths write only
  the four-byte tag 2 to the result. The earlier accumulator write
  remains in the input scratch record, with no size write in this
  suffix. This says nothing about committing the scratch record
  to an account.
* After the product check, 0x448c0da subtracts payment from cash.
  Even on overflow, the continuation at 0x448c29e restores the
  saturated difference to R12 and proceeds to the size addition.
  The normal size store is 0x448c0ef. Its overflow counterpart
  is 0x448c2ee. Both precede subtracting exposure from the
  accumulator and adding it back to cash.
* At 0x448c10f the target tests the new size and saves equality
  in BPL before comparing cash with the floor. Rust tests R15
  after handling the floor. Even the two-report shortfall path
  preserves this decision across calls. At 0x448c527 the target
  skips folding when BPL is zero. The low half of the vector
  loaded at 0x448c54a contains the updated size. The result copy
  writes 64 bytes and the final cash word at +64.

### Comparison and controls

payment.py rebuilds events.py twice and requires the complete
events.log replay, including the ELF Location and GOT operand
checks. It uses the same whole bodies in flat.log. The Rust
transition is still 3,333 bytes versus 3,317. No relocation mask
or aligned-window credit applies. Local raw comparisons follow.

| Target VA | Object offset | Region | Equal bytes |
| --- | --- | --- | ---: |
| 0x448c0d7 | +0x4ba | Payment through final exposure addition and JO | 40/56 |
| 0x448c543 | +0x541 | Successful result copy | 48/48 |
| 0x448c573 | +0x68f | Shared epilogue | 18/18 |

The object jumps between the last two regions. The target falls
through. The epilogue is the one already checked for zero delta.

The comparison follows both successors of each conditional jump,
ordering them by predicate truth. It compares the ordered predicates,
report sites and store addresses, widths and value expressions.
It treats ADD as commutative, represents indexed sums as additions,
tracks SETE through the byte test, and preserves conditional moves
as expressions. It drops volatile registers and flags at each report.
The input, result and stack are disjoint. Only private aligned
spills are omitted from the effect trace. Calls are assumed to
return without changing those buffers. Expression comparison is
specific to the decoded instruction subset and the validated
entry roles. No captured code runs.

payment.log records the half-open spans, local bytes and counts.
The comparison visits 248 target instructions (1,009 bytes) and
253 object instructions (1,020 bytes) before the epilogue.
The 968 paired control-flow paths include 960 successes and eight
rejections. This enumerates syntactic alternatives without solving
their feasibility. For example, the nine-report path takes both
size overflow and a zero-size result, which saturation precludes.
The 15 same-length edits include arithmetic direction, inverted
conditions, a missing payment restore, wrong tag, shifted cash
store and copying the wrong vector. Each changes a compared
predicate or effect.

From the repository root, with the events.py toolchain and locked
dependencies, reproduce with

```sh
p=research/work-items/RE-007-risk-netting-side
taskset -c 0-3 python3 -B "$p/payment.py" > work/netting-payment.log
diff -u "$p/payment.log" work/netting-payment.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

This leaves entry paths, quotient panic, divisor validity,
nonreturning reports, caller integration and full identity open.

### Residual size and direct settlement

guard.py also compares the updates **before** the decision to open.
At 0x448bffd (object +0x3d9) the incoming RCX is the requested
delta, R11 the signed closed amount, and RBX the prior size.
The target subtracts R11 from RCX, then adds R11 to RBX. Across
both saturation handlers the remaining delta and stored size
stay in RCX and RBX at the guard, versus R14 and R15 in Rust.
The four syntactic overflow combinations preserve the same two
expressions, the price, floor and cash and the ordered report
sites. The normal and overflow stores are 0x448c01b and 0x448c4e5.
The comparison visits 58 target instructions (222 bytes) and 56
object instructions (217 bytes) before the tests. This cut treats
the incoming quantities as independent. In a valid close the
opposite signs and bounded magnitude constrain both operations.

The instruction checks cover the fallthrough and overflow continuations.
The object tests residual delta first. Zero skips opening and leaves
the actual new size in R15. Otherwise, zero size selects opening.
For two nonzero values, equality of SETLE(delta) and SETG(size)
selects the floor and R15D holds the nonzero sentinel 1. The target
tests size first. Zero size with zero residual sets BPL to one at
0x448c518, and zero size with nonzero residual selects opening.
For nonzero size the target clears EBP and bypasses opening on zero
residual or unequal SETG results. Thus the nine sign pairs give four
opening choices, four direct settlements without folding and one
direct settlement with folding.

guard.log includes the nine cases and checks the floor exits again
from these sentinel states. The five shortfall alternatives are no
shortfall or the four combinations of two subtraction overflow flags.
Folding adds another possible report for each, yielding ten paths
when enabled. These reuse the settlement code already measured above.
Eight inverted branch conditions fail the instruction checks. Five
same-width changes to the residual arithmetic, post-report restore
or store fail the expression checks. No new window or gate is claimed.

Run after payment.py so the archive and relocation checks apply.

```sh
p=research/work-items/RE-007-risk-netting-side
python3 -B "$p/guard.py" > work/netting-guard.log
diff -u "$p/guard.log" work/netting-guard.log
```

Next bind the two close branches to these inputs at 0x448bffd,
especially the path that folds a negative accumulator before crossing
through zero size.

## RE-007 #3916 · Connecting the close and cross paths at 0x448bc30

Same Linux x86-64 #115 digest as above. This extends the payment
comparison using the same 3,333-byte Rust transition from close.rs
and 3,317-byte target FDE. The question is whether the two close
branches deliver the same state to the residual calculation, including
when an overflow report interrupts the arithmetic. The plain cross
update reuses one overflow decision, which needs a separate check.

### Close by share or cost

The size change and old size are nonzero and have opposite signs on
the fallthrough at +0x85. The instructions through +0xba select the
unsigned minimum of their magnitudes in R14 and give it the delta
sign in R11. Even for i64::MIN, the other input is positive, so
the minimum fits. At +0xba the comparison starts with these values
and the two magnitudes in R13 and RBP as separate common inputs.
It follows both bodies to rejection or the residual calculation
at 0x448bffd (object +0x3d9).

* A high-bit price or overflow of price times the signed close
  writes tag 2. Overflow multiplying the same price by the **old**
  size instead goes to 0x448bfb7. A positive old size selects
  sharing. Otherwise the cost branch starts at 0x448bfc0.
  With a fitting second product, the sign test uses its sum with
  the accumulator, including the returning report at 0x448c619
  and saturation on overflow.
* Sharing debits the accumulator by the converted share, adds
  the share to cash, then subtracts cost from cash. Even after
  that subtraction reports, CMP at +0xb62 repeats the separate
  share-minus-cost overflow test from +0x276. Its report at
  0x448bed3 changes neither cash nor the accumulator.
* The cost branch writes the accumulator minus cost and evaluates
  the tentative size addition before the magnitude test. The target
  compares RBP with R13 using JAE, the object R13 with RBP using
  JBE. Only a strictly larger requested magnitude and zero tentative
  size cause a cash addition and an accumulator clear. This holds
  through the JB and JA continuations of the size report too.
  The actual size write follows in the residual block.

legs.py compares ordered predicates, stores, report arguments by
role and the two live results. It checks the price, delta, closed
amount, prior size, floor and pointers at the join. Of 98 syntactic
paths, two reject, 48 take the cost arm and 48 take the share arm.
The walk covers 256 integer instructions (1,085 bytes) on #115 and
262 (1,100 bytes) in Rust. There is no assertion that all flag
combinations can occur. In particular the tentative size addition
of opposite-signed inputs cannot overflow for a valid close.

The comparison represents the floating-point calculation by a
common expression after separately checking its inputs and code.
The ranges +0xf9..+0x181 and +0x220..+0x24b in the target correspond
to object offsets +0xf9 and +0x224. They agree raw in 116/136 and
35/43 bytes. All differences lie in six PC32 loads or four local
jump operands. Each jump reaches the corresponding clamp or
conversion instruction. The six ELF data references select the
same bytes at five distinct target addresses. R13 is overwritten
with i64::MAX at +0x134 and is still used in the cold subtraction
handlers. Floating-point environment equality is assumed. The
earlier share.log covers rounding separately.

### Nonzero delta with mode zero

From +0x17, SETO BPL captures overflow of the size addition. The
first report uses 0x648ba08. The signum comparison uses R15, which
is saturated on overflow. R14 retains the wrapping sum. The test
at +0x1ae consumes the saved overflow bit and reaches the second
report at 0x448bf90 with 0x648b9d8. Both reports precede the size
write and payment check. Size overflow followed by a rejected price
therefore still reports twice. The 16 alternatives in legs.log
correlate BPL with the first JO, branch on signum equality, then
check the two price rejections and both cash subtraction outcomes.
The mode-zero and nonzero-delta restrictions are explicit. This
does not compute the caller's cross account summary.

### Full extent accounting and negative result

The partition below is by **kind of check**. It deduplicates the
sites visited by several branches. The instruction templates include
the signum and mode tests, size and cap selection, division and
residual guards. The zero-delta row includes the common epilogue.

| Check | Rust instructions / bytes | #115 instructions / bytes |
| --- | ---: | ---: |
| Symbolic paths | 655 / 2,684 | 646 / 2,662 |
| Floating-point blocks | 34 / 179 | 34 / 179 |
| Zero delta and epilogue | 28 / 86 | 28 / 86 |
| Two panic blocks | 12 / 74 | 12 / 74 |
| Remaining instruction templates | 83 / 310 | 84 / 316 |
| Complete symbol or FDE | 812 / 3,333 | 804 / 3,317 |

All 58 object fields are accounted for. The 22 reporting calls
and 22 Location references reuse events.py. The allocation uses
six fields. The other eight belong to the panics at 0x448c152
and 0x448c900. Both reference 0x7d3212 (43 bytes), the zero-sized
error vtable 0x648c598 with formatter 0x43cce10, and GOT slot
0x64df6a0 resolving to 0x1680c30. In this build the two source
Locations are math.rs 156:51 and 120:42. The targets are
qtys/mod.rs 847:1 and 848:1. Even placing each block's four
actual fields at the respective target addresses leaves byte
25 different in both, RSP+0x17 versus RSP+0x1f for the error
pointer. No masking of that slot or credit for either block.
Both vtable edges select the **same local definition** in this
transition's codegen unit. Following it in each archive repeats
the earlier link.py comparison with the new close.rs and recorder.
The 0x43cce10 formatter agrees in 263/293 raw bytes, all 293
after placing eight fields, and the frame checks pass. Its two
calls resolve to a single unit formatter at 0x46dc890, with 13/21
raw bytes and all 21 after placing the literal and Formatter::pad
GOT reference. Here the source CFA instruction stream contains
eight DW_CFA_nop bytes versus four on #115. The previous archive
had four. This is an unwind byte mismatch even though the rules
are unchanged. The formatter belongs to the existing foundation
window node115-conc-w17-43cce10. Neither helper is counted again.

legs.log retains both complete body hashes, raw panic blocks,
comparison counts and controls. Two fresh archives reproduce the
transition and frame. Controls change 15 close instructions,
seven cross instructions, six data operands, four floating-point
branches, one arithmetic opcode and ten panic operands or slots.
All are rejected. This disjoint accounting does not prove equality
of composed paths, hardware faults, panic payloads, linked helpers
or unwind metadata. The extent mismatch remains unregistered here.
No identity gate changes.

Run payment.py and guard.py as above, then from the repository root

```sh
p=research/work-items/RE-007-risk-netting-side
taskset -c 0-3 python3 -B "$p/legs.py" > work/netting-legs.log
diff -u "$p/legs.log" work/netting-legs.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Next isolate the lifetime of the conversion temporary that occupies
RSP+0x17 and the overlapping spill choices at +0x10 and +0x18.
Check both panic sites and the full unwind row on every build.

## Account default and conversion stack in the recorder build

RE-007 #3916, base 8faabd0d99, same Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Can the two conversion units, the overflow recorder and the real default
account callbacks coexist in the same netting build? From the repository
root with Capstone 5.0.7, pyelftools 0.33 and the locked inputs above run

```sh
p=research/work-items/RE-007-risk-netting-side
taskset -c 0-3 python3 -B "$p/force.py" > work/force.log
cmp "$p/force.log" work/force.log
taskset -c 0-3 python3 -B "$p/link.py" > work/link.log
cmp "$p/link.log" work/link.log
bash "$p/run.sh"
```

The two fresh rustc 1.95.0 builds use the flags in force.log. link.build
now also accepts the events.source version of the transition and the
two corresponding vtable field offsets. The original build remains the
default. Each new build follows the position reader, the recorder edges
and both conversion formatters. The complete caller and transition byte
strings still equal the unplaced bodies in reader.log and flat.log
respectively, despite the different referenced definitions. The live
archive supplies the following additional evidence.

* At ELF VA 0x469b9d6 the lookup returns in RAX. The next test uses the
  dword at 0x64fdaf8, even on a hit. Nonzero sends control to 0x469bb69,
  which puts 0x64fda80 in a stack capture, passes its address through a
  second slot, saves RAX in R15 around the indirect call at 0x469bba7,
  restores it and rejoins at 0x469b9e9. Only there does the null test
  select the fallback or the returned account. This supports eager
  forcing, including when the returned pointer is non-null.
* The 128-byte static has initial state 3 at +120 and a RELATIVE pointer
  to 0x44e9f40 at +0. Its 40-byte Once vtable at 0x648c498 has two
  methods at +24 and +32. Both resolve from ABS64 in the caller unit.
  The call and the callback unwrap use the same rustc once.rs file
  at 0x44e31f, line 219, columns 20 and 49 respectively. Both complete
  138-byte callback FDEs (0x44dd1b0, 0x44db370) have 128 raw equal
  bytes each, equal unwind records apart from placement and 138 equal
  bytes after applying the three recorded four-byte RELA fields each.
  These are two placements of one unplaced body already covered under
  rust-std. The callback clears the captured pointer before testing it,
  branches on null and on the poison byte at +4, calls through the
  captured cell and copies 120 bytes back on success.
* force.log pairs object ranges [0,0x127), [0x1de,0x255) and
  [0x2be,0x308) with node offsets [0,0x127), [0x1d9,0x256) and
  [0x2c5,0x30f). Of 488 object bytes, 223 are in unchanged instructions
  outside 21 relocation operands' instructions, seven branches and 17
  stack references. Those exceptions are checked by role and operand
  separately. No byte mask or aligned-window credit is applied.
  On the node both conversion panic paths take RDX from RSP+11, one
  byte below the saved side, versus RSP+19 in Rust. The Once capture
  moves from +24 to +160 and both uses grow by three bytes. The closure
  slot at +48 later holds the summary and then the transition result.
  The position input at +272 lives separately. A uniform stack shift
  cannot explain these differences.
* The same 456-byte allocation yields a different restore PC. The single
  differing CFA program byte changes the advance from 433 to 405 after
  PC 17, exactly the ends of the two stack restores. The checks reject
  54 independent instruction displacement changes, wrong callback and
  initializer pointers, an extra vtable pointer, shifted callback
  boundaries and one mutation per placed callback byte.

The 776/783 caller and 3333/3317 transition remain unequal. The summary
computation at 0x3beb980, the Once implementation itself, the panic
implementations and final linkage remain outside this check. No new
registry entry or gate. Next isolate the leverage dispatch and both
addition error slots after the call at 0x469bab2.
