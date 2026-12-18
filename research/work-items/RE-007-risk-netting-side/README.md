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
