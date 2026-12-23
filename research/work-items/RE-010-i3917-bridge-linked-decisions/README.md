# RE-010 #3917 · Do the three Bridge2 decision wrappers link to the tracker model?

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Bridge callers, l1-shared tracker specializations and their cleanup paths.
All addresses are ELF VAs. Source base 6fbce5931b. Static comparison only.

## Result

The [deposit probe](../RE-011-i3917-bridge-deposit-decision/) returned a
supplied decision. The [finalization probe](../RE-011-node115-bridge-identity-batch-18/)
stopped at external recording calls. Here the three complete wrappers call
actual [tracker specializations](trackers.rs) in one linked image. Their
result is an optional triple of two maps and the value. [The wrappers](wrappers.rs)
use the original key and the returned value and drop both maps. Epoch and
withdrawal use [vote](../../../src/bridge/src/vote_decision.rs) directly.
The deposit specialization has a second voter population.

| State call sites | Wrapper range | Tracker | Raw equal | Equal outside RELA |
| --- | --- | --- | ---: | ---: |
| 0x44d65d7, 0x44d660b | 0x3f0e670..0x3f0e91a | 0x368d380 | 652/682 | 650/650 |
| 0x44d80c1 | 0x3f0e920..0x3f0eb08 | 0x368b9d0 | 463/488 | 460/460 |
| 0x44d7df5 | 0x3f0eb10..0x3f0ed7a | 0x368c5b0 | 593/618 | 590/590 |

Each wrapper calls at +0x32. The epoch path now connects a matched
wrapper to a matched 3035-byte tracker. On the other two paths only
the wrapper and selected callees match. Their trackers remain 3823/3933
and 3528/3529 bytes respectively (probe/target). The four incoming
sites are checked in the target only.

## Cleanup edges

The two sites in each tracker call the same result destructor. The last
column identifies the second-map release on unwind. These names describe
the compiled model. In particular the uninhabited second signer is an
inference from the generated code.

| Tracker | Two call sites | Result drop | Bytes | Second map |
| --- | --- | --- | ---: | --- |
| 0x368acd0 | 0x368b7ea, 0x368b9b1 | 0x36d5270 | 362 | 0x36cf740 |
| 0x368e2e0 | 0x368ecd8, 0x368ee99 | 0x36d3780 | 362 | 0x36cf740 |
| 0x368b9d0 | 0x368c3be, 0x368c598 | 0x36d18e0 | 330 | 0x36e1920 |
| 0x368c5b0 | 0x368d19a, 0x368d366 | 0x36d3a40 | 330 | 0x36e1920 |
| 0x368d380 | 0x368e0e9, 0x368e2ca | 0x36d69c0 | 362 | 0x36ce010 |

The wrapper unwind edges reach 0x3f1c650 for deposit and 0x3f46120 for
both finalizations. Their 171 and 139 bytes repeat the respective layouts
and bindings of 0x36ce010 and 0x36e1920. The signature result drops are
twins, as are the two 330-byte drops. Each pair has separate compiler
symbols and target FDEs. Grouping by equal bytes outside RELA, field
offsets and ordered target destinations leaves **nine distinct layouts**
among these 13 functions. Their representatives have 3148/3323 raw and
3135/3135 outside 47 fields. All are already measured in the registry.
No new coverage or gate change.

The [comparison](linked.json) includes these 13 physical FDEs plus the
[eight earlier comparisons](../RE-010-i3917-bridge-finalized-flow/integrated.py)
rebuilt with the triple return type. The earlier verifier runs with
three updated expected Rust drop symbols derived from the specializations.
There are 21 relocation-qualified bodies, zero raw-equal, 16190/16964 raw
bytes and 16132/16132 outside 208 four-byte linked .rela.text fields.
These totals describe the physical [linked output](linked.bin) only.
Two unmatched tracker extents are excluded. Each reference is checked
in both images. All 40-byte wrapper and 36-byte result exception tables
agree. The five map drops have no LSDA. Frame checks validate the CIE
distance and PC at FDE +4 and +8, and for zPLR the LSDA and indirect
personality links at FDE +17 and CIE +19 before excluding these four-byte
fields. No instruction edits or placement.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e), Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7. Run from repository root with the cached locked dependencies
of the [error model](../RE-005-node115-error-drop-glue/candidate/).
The verifier creates two clean directories in work/, compiles the base
rlib with bitcode and uses the locked overflow-checked ThinLTO release
profile and --emit-relocs. Pass --write to regenerate the two comparison
files. Only independently authored tests run.

```sh
p=research/work-items/RE-010-i3917-bridge-linked-decisions
python3 -B "$p/linked.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --locked --offline -j1 --manifest-path src/bridge/Cargo.toml --target-dir work/tests17 --test vote_decision --test finalize_vote
python3 -B -m pytest -q tests/test_bridge_signature_trackers_115.py tests/test_bridge_deposit_votes_115.py tests/test_action_wire_error_drop_glue_115.py tests/test_action_wire_error_drop_copies_115.py
make verify catalogue-check
```

[Offline output](offline.log) retains both build results and per-body
counts. Every single-byte change, omitted field and truncated body fails.
For the 13 wrapper and cleanup functions the checker also rejects each
redirected binding and mutations of frames, CIEs and available LSDAs.
The Rust tests include absent decisions, release order, and different
submitted and recorded values. They exercise the source model only.

## Remaining gaps

The final u64 forwarded by the finalization wrappers is unused by the
two tracker specializations. Its original type and meaning are unknown.
The model retains the earlier stand-ins for quorum and error payloads.
The five tree drains are checked as call destinations. The validator,
empty and signature drains at 0x3911120, 0x3909ff0 and 0x3909890 build to
958, 850 and 958 bytes against 938, 834 and 938. Equal lengths at
0x39094e0 and 0x39114d0 still leave instruction differences. Allocator,
personality, vtables, data placement, the full denominator and integrated
node identity remain open. Next isolate the tree drain code generation
shared by the validator drop and the insertion at 0x3cdf6b0.

## Following the five tree drains

The [Wave 20 library census](../RE-002-node115-wave20-mono-link/)
records cg2 for all five tree iterators. To test whether those bodies
also occur in the typed tracker build, run the same comparison with
two codegen units for the final binary crate. The only extra compiler
argument is `-Ccodegen-units=2`. The base rlib and locked dependencies
keep the original settings. The earlier 16-unit result remains a
separate comparison. Run from the same directory with the tools above.

```sh
p=research/work-items/RE-010-i3917-bridge-linked-decisions
python3 -B "$p/linked.py" --drains
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Two clean builds](drains.log) connect all ten tracker cleanup calls
to five complete result drops, three second-map drops and five distinct
IntoIter::dying_next bodies. Starting at the compiled calls distinguishes
the four 938-byte cases without picking a function by byte similarity.
[The records](drains.json) retain all 13 FDE comparisons and the
[unmodified linked symbols](drains.bin) in record order.

| Tree drain range | Inferred key and value | Leaf / internal sizes | Raw equal | Equal outside RELA |
| --- | --- | ---: | ---: | ---: |
| 0x3911120..0x39114ca | Digest, unit | 368 / 464 | 906/938 | 906/906 |
| 0x39094e0..0x390988a | Address, unit | 232 / 328 | 906/938 | 906/906 |
| 0x3909ff0..0x390a332 | NoVoter, unit | 16 / 112 | 802/834 | 802/802 |
| 0x3909890..0x3909c3a | Digest, Signature | 1160 / 1256 | 906/938 | 906/906 |
| 0x39114d0..0x391187a | NoVoter, Signature | 808 / 904 | 906/938 | 906/906 |

Each function has four static deallocation sites. The first and third
call RBX after loading the deallocator from slot 0x64df4a0. The other
two use that slot directly. ESI takes the larger size before CMOVE
selects the smaller size. The 96-byte increase is consistent with twelve
child pointers. Two PC-relative loads at the end identify navigate.rs
600:48 and 198:39 in both images. Each precedes a call through the
unwrap_failed slot (node 0x64df830). All five 20-byte exception tables
agree in full. The uninhabited key cases are static specializations.
No populated tree of such keys is inferred.

Across the 13 physical extents 6518/6813 bytes agree raw and 6501/6501
outside 78 actual four-byte fields. The two pairs of result-drop twins
leave 11 distinct layouts with 5861/5861 outside 65 fields. The five
drains alone contribute 4426/4426 outside 40 fields. The verifier
rejects mutations as above and an eight-byte size change for each
drain. For the two unit-payload results it checks the compiler's Votes
drop symbol at both call sites instead of a triple drop symbol.

These results overlap the earlier eight cleanup functions. No new
registry or gate credit. The two-unit deposit wrapper has 680 bytes
against 682. The epoch
and withdrawal wrappers have equal lengths but differ in 127 and 128
bytes outside the seven relocation fields in each. The controls retain
their complete compiler output, with no alignment for unequal extents.
These comparisons cannot establish a simultaneous match for both
builds or the original build profile. Next isolate which compilation
boundary preserves the 16-unit wrappers and the two-unit tree drains
in one image.

## Withdrawal tracker at 0x368c5b0 · partial result

Run from the root with the same locked dependencies.

```sh
p=research/work-items/RE-010-i3917-bridge-linked-decisions
python3 -B "$p/finalized.py"
```

The call at 0x3f0eb42 reaches the complete FDE [0x368c5b0, 0x368d379).
This separate experiment uses the default CGU count with
`-Cllvm-args=-memssa-check-limit=40`. It moves the digest into Done,
clones the saved digest and the first map, then pairs the digest with
the second clone before returning the triple. This is a code generation
hypothesis for the probe's concrete clone types. It does not establish
the original Rust expressions or the behavior of arbitrary Clone impls.

Two fresh builds yield the same [3529 bytes](finalized.bin) and
[comparison](finalized.json). The 715 instruction boundaries, branch
and landing edges, CFI under the masks above and entire LSDA agree.
The [prior probe](../RE-010-i3917-bridge-finalized-flow/result.py)
left 65 differences outside RELA. Here 3387/3529 bytes agree raw and
3379/3385 agree outside 36 four-byte fields. The two calls at
0x368d19a and 0x368d366 now resolve to the same triple destructor
corresponding to 0x36d3a40. The field walk checks symbols, destinations,
source locations and repeated references. Callee identities remain
hypotheses where their bodies have no independent match.

All six differences are low bytes of RSP displacements within
[0x368d03e, 0x368d06e). Each pair below is one 8-byte load and store.

| Order | Target source → destination | Probe source → destination |
| --- | --- | --- |
| 1 | +0x120 → +0x1e0 | +0x110 → +0x1d0 |
| 2 | +0x110 → +0x1d0 | +0x118 → +0x1d8 |
| 3 | +0x118 → +0x1d8 | +0x120 → +0x1e0 |

The prior symbolic stack interpreter checks the entire 80-byte transfer
starting at 0x368cffb, including no jump into the sequence and no
overlapping writes. Only RCX differs on exit. The LEA at 0x368d06e
overwrites it from R12 before use. This is a local observation under
ordinary stack access. No copy bytes are masked or reordered. The
[negative controls](finalized.log) cover mutations at every byte, each
missing field, truncation and a wrong stack slot at each of the six
positions on both sides. The comparison fails relocation-qualified
identity and remains unregistered. The next question is which lowering
of the second map copy emits the trailing word first.

### Where the three loads originate in this build

The [compiler dump excerpt](finalized.log) shows two transfers at
offsets 0 and 16 of stack object 8 immediately before LLVM's
`x86-avoid-sfb` pass. That pass splits the first 16-byte transfer
into two 8-byte transfers. The final 8-byte transfer stays last.
The ascending order is already present before machine scheduling.
A trailing-word-first copy before this split would be consistent
with the node. No target compiler intermediate form is available.

To reproduce the excerpt, run the following from the repository root
with `p` set as above. The second compilation enables diagnostic dumps.
The extracted symbol still compares byte-for-byte to finalized.bin.

```sh
d=$(mktemp -d "$PWD/work/finalized.XXXXXXXX")
PYTHONPATH="$p" python3 -B -c 'from linked import *; build(Path(sys.argv[1]), finalized=True)' "$d/probe"
(
  cd "$d/probe"
  cargo +1.95.0 rustc -j1 --offline --locked --release --bin node115_error_drop -- \
    --extern base=libbase.rlib -Clink-arg=-Wl,--emit-relocs \
    '-Cllvm-args=-memssa-check-limit=40 -filter-print-funcs=a368c5b0 -print-before=x86-avoid-sfb -print-after=x86-avoid-sfb'
) >"$d/dump" 2>&1
grep -E '^# .*Dump|MOV(APS|64)(rm %stack\.8,|mr %stack\.25,)' "$d/dump"
PYTHONPATH="$p" python3 -B - "$d/probe/target/release/node115_error_drop" <<'PY'
from linked import Image, Path, sys, HERE, require
image = Image(Path(sys.argv[1]).read_bytes(), False)
(pc, n), = [(a, n) for a, (s, n) in image.symbols.items() if s == 'a368c5b0']
require(image.read(pc, n) == (HERE/'finalized.bin').read_bytes(), 'dump changed symbol')
PY
```

## Direct callee comparison for the withdrawal tracker

[withdrawal.py](withdrawal.py) tests whether the calls from 0x368c5b0
can reach matching bodies together. Source base b2dafff86a, same #115
digest, platform, toolchain, locked probe and static scope as above.
Run from the repository root with cached dependencies.

```sh
p=research/work-items/RE-010-i3917-bridge-linked-decisions
python3 -B "$p/withdrawal.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --locked --offline -j1 --manifest-path src/bridge/Cargo.toml --target-dir work/bridge72-tests --test vote_decision --test finalize_vote
python3 -B -m pytest -q tests/test_bridge_signature_trackers_115.py tests/test_bridge_withdrawal_votes_115.py tests/test_action_wire_error_drop_glue_115.py tests/test_action_wire_error_drop_copies_115.py
```

The checker makes two fresh pairs of builds at the same MemorySSA
limit of 40. Each first build must reproduce finalized.bin. Each second
build uses the shared [key projection](../RE-010-i3917-bridge-voter-vectors/project.rs)
for both voter populations. OccupiedEntry::into_mut also uses row_mut,
as get_mut already does. These expressions are hypotheses. No original
Rust source or compiler intermediate form is known.

The control quorum symbol for 0x36872c0 differs at nine bytes outside
RELA. Both calls, at 0x368cdf3 and 0x368ce40, now reach one matching
529-byte symbol. The two or_default bodies and insert previously pointed
at two different probe Locations for target 0x647dc88. All three now
point at one Location. Its contents still differ, base.rs line 163
column 17 versus base/src/l1_map/entry.rs line 64 column 17.

### Observed paths

The FDE at [0x368c5b0, 0x368d379) contains 25 direct calls. One goes
to the _Unwind_Resume PLT. The other 24 reach 20 distinct FDEs.
Four destinations repeat, 0x455b110, 0x36872c0, 0x3cdf6b0 and 0x36d3a40.
The six stack displacements described above still differ in the caller.
Its bytes are excluded from the callee totals.

| Tracker call | Map operation | Vacant insertion | Recursive insertion |
| --- | --- | --- | --- |
| 0x368cca7 | 0x3f161e0 | 0x370e7d0 | 0x34e97b0 |
| 0x368cdd8 | 0x3f17320 | 0x3706fb0 | 0x34d0c80 |
| 0x368ce2a and 0x368ced5 | 0x3cdf6b0 | 0x370a420 | 0x34d63e0 |

The three recursive symbols span 5,086, 4,741 and 2,499 bytes.
The other two deeper comparisons follow error cleanup from 0x368c69c
through 0x36dae30 to 0x36db3e0 and 0x36dfe60. The existing cleanup
checker verifies all 225 jump-table entries in this image.

| Scope in this build | Raw equal bytes | Equal outside RELA | Four-byte fields |
| --- | ---: | ---: | ---: |
| 20 direct callees | 12184/12783 | 12131/12131 | 163 |
| Same 20 plus eight deeper bodies | 25419/26757 | 25337/25337 | 355 |

0x4551810 and 0x458ac40 agree raw. The other 26 agree only after
excluding the actual linked displacement fields. All 28 lengths differ,
so none are byte-layout twins in this selection. The [records](withdrawal.json)
give the exact addresses, FDEs, body hashes, offsets into the
[unaltered compiler output](withdrawal.bin), repeated bindings,
GOT slots, data references and unwind checks. The last 3,529 bytes are
the separate caller comparison, 3389 raw equal and 3379/3385 outside
its 36 fields. Use --write to regenerate the binary and JSON.

The [offline run](withdrawal.log) checks rel32 arithmetic, callee families,
dynamic imports, assertion strings, source locations, CIE and FDE links
under the masks above and the decoded exception tables. Controls include
truncation, first/middle/last byte changes, field omissions and redirects,
plus the earlier tracker and cleanup controls. No captured execution.

This establishes simultaneous code generation for these edges. No new
registration or gate change. There are 34 further distinct direct helper
addresses outside this selection, excluding the PLT. Most urgently,
0x36c7f70 is a 1,204-byte staking decision behind a 97-byte probe stand-in.
The three tree_next destinations are five-byte jumps in this build.
Allocator bodies, indirect cleanup through vtables, personality code,
data placement and the rest of the component remain open. Next test
whether inlining the iterator step into tree_next preserves all three
call sites and the 20 direct comparisons.

## Can the same withdrawal build reproduce the policy panic and vector growth?

Source base 5b75fa47b9, same Linux x86-64 #115 digest above. The earlier
28 comparisons stop before three tree-to-vector conversions and the
uninhabited-key panic behind the second clone. This experiment follows
direct Rust calls from 0x368c5b0 through every matching body until a
comparison fails. It includes shared library code as supporting evidence.
It does not assign those bodies to bridge or add registry windows.

From the repository root with the locked dependencies cached, Python
3.12.3, pyelftools 0.33, Capstone 5.0.7 and Rust 1.95.0:

```sh
p=research/work-items/RE-010-i3917-bridge-linked-decisions
python3 -B "$p/policy.py" >work/policy-replay.log
cmp "$p/policy.log" work/policy-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[policy.py](policy.py) runs the previous paired comparison in each fresh
directory and checks both original withdrawal artifacts. It then compiles
[the policy enum](../RE-010-i3917-bridge-vote-steps/policy.rs) as an rlib
and imports that type in place of the local definition. The build retains
the same optimization, overflow checks, MemorySSA limit, emitted relocations
and source line coordinates. No target execution. Use `--write` to regenerate
[the unmodified linked ranges](policy.bin) and [comparison records](policy.json).
The [offline log](policy.log) summarizes the two-build replay.

**Observations.** At 0x391cbb9 and 0x391cbd0 the displacement fields in
the clone at 0x391ca70 both lead to 0x34affe0..0x34afff3. Its +9 byte
is 0x47. The target at 0x797d20 contains the 71-byte diagnostic
`` attempted to instantiate uninhabited type `hard_quorum_policy::NoVoter` ``.
The local enum produces 0x33 and a 51-byte diagnostic, rejected even
though the function lengths agree. The separate crate reproduces the
literal, the immediate and the call through 0x64e1f18 to 0x1680c90.
This supports the type path. It cannot establish the original crate graph.

The three distinct conversion calls converge on one reserve and growth
implementation. All coordinates below are ELF VAs. Fields point to the
first byte of the displacement.

| Map operation | Conversion field | Conversion FDE start | Reserve field |
| --- | --- | --- | --- |
| 0x3cd0480 | 0x3cd0542 | 0x3db4bb0 | 0x3db4dcd |
| 0x3cd29b0 | 0x3cd2a6c | 0x3dc25e0 | 0x3dc2803 |
| 0x3cdf6b0 | 0x3cdf774 | 0x3dc54a0 | 0x3dc564b |

All three reach 0x43bd910. Its field at 0x43bd970 reaches 0x43bd550.
The four slots 0x64df580, 0x64df588, 0x64df590 and 0x64df480 bind the
rallocx, realloc, mallocx and malloc paths. These functions were studied
[for voter vectors](../RE-010-i3917-bridge-voter-vectors/). Here all
three conversions, the corresponding drop paths and the policy panic
coexist with all 20 direct tracker callees in one linked image.

| Selection | Raw equal bytes | Equal outside RELA | Four-byte fields |
| --- | ---: | ---: | ---: |
| 59 matched target FDEs | 32975/34894 | 32822/32822 | 518 |
| 48 distinct layouts, lowest VA per group | 30646/32408 | 30508/30508 | 475 |

Two layouts match raw. The remaining 46 require relocation qualification.
The same per-field and unwind checks and corruption controls as above
apply, including 37 FDEs with exception tables. The layout grouping uses
complete non-field bytes and ordered field offsets and kinds. This
conservatively folds even twins with different destinations. Each
destination is checked separately before grouping. At 0x36d1a18 and
0x36d3b78 the target refers to the same 0x36e1920 cleanup, while the
build has two distinct copies. Both compare with the same symbol and
call 0x3909ff0's counterpart. The extra copy is recorded as
`alternative` and excluded from both counts. This remains a placement gap.

**Limits.** The walk has 18 unmatched direct destinations, with source
bytes and both hashes retained under `gaps`. Sixteen differ in length,
including the staking stand-in and three iterator jumps. The other two
are 0x392ffe0 and 0x3935fe0. Each differs at 14 non-field bytes. At +0x43
and again at +0x1f4 or +0x1ac respectively, the target moves RBX into
RDI before clearing EAX with MOV. The probe reverses these instructions.
The caller still has six stack operand differences. None receive credit.
No claim about callees beyond failed comparisons, indirect calls, allocator
internals, vtables, whole-ELF placement, component denominator or gates.
Next isolate the two drop schedules while retaining all three reserve paths.

## Can a library build recover the one-byte gaps in promotion and insertion?

Source base eab251fb5b, same Linux x86-64 node #115 and tool versions.
The policy build has three BTreeMap promotions, a voter collector and three VecDeque inserts
one byte shorter than their target FDEs. Run these checks from the repository root.

```sh
p=research/work-items/RE-010-i3917-bridge-linked-decisions
python3 -B "$p/ring.py" >work/ring-replay.log
cmp "$p/ring.log" work/ring-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[ring.py](ring.py) first reproduces the policy evidence as its control.
For the candidate it exports the same retention function from a Rust
2021 rlib and links a separate driver with ThinLTO. Both use 16 codegen
units, optimization level 3, overflow checks and MemorySSA limit 40.
Dependencies come from the same locked offline release build. The driver
retains link relocations. Neither image runs. Use `--write` to regenerate
[ring.bin](ring.bin) and [ring.json](ring.json). See [ring.log](ring.log)
for the two fresh builds.

**Evidence.** Six call instructions in 0x368c5b0 select five map functions.
Their displacement fields at +0x6ee, +0x6f8, +0x81f, +0x829, +0x87b and
+0x926 identify the first two entry/default pairs and two calls to one
insert. Each parent below is itself compared. Coordinates are ELF VAs.

| Promotion field → function | Sort slot → function | Ring field → function | Growth slot → function |
| --- | --- | --- | --- |
| 0x3cd0636 → 0x388d4b0 | 0x64e9008 → 0x36e48d0 | 0x3f16348 → 0x454a430 | 0x64ead48 → 0x455e560 |
| 0x3cd2b5a → 0x38930b0 | 0x64e90a8 → 0x36e7bb0 | 0x3f17458 → 0x45483d0 | 0x64eac78 → 0x4561b20 |
| 0x3cdf84d → 0x388cc70 | 0x64e5860 → 0x3700af0 | 0x3cdfa29 → 0x454ab30 | 0x64e5f38 → 0x455e1a0 |

The seventh field is reached via 0x368c5b0+0x844 and 0x36872c0+0xd2.
The collector at 0x451d640 uses 0x64e4e18 to reach 0x36e3320.
The comparator verifies these two incoming edges despite the changed
quorum size (531 versus 529). Both 0x36e3320 and 0x3700af0 compare as
full bodies. Each has a separate drift sort destination.

All seven control calls use E8 and reference the expected sort or growth
symbol. All seven fail the complete extent test. The library build emits
FF 15 at the same opcode offsets, and both ELF dynamic maps now resolve
the corresponding GOT slots. The PIE control changes just the model rlib to
`-Crelocation-model=pie`, leaving the driver flags and source unchanged.
All seven calls revert to E8 and all seven bodies are again one byte
short. The five map parents still compare, as do the sum at 0x4351f60,
quorum at 0x36872c0 and vector at 0x3dbacc0. The PIE results under
`pie` are controls and excluded from totals. This isolates the effect
of the relocation model without identifying the original Cargo graph.

The three ring inserts each call their own wrap-copy helper twice.
0x457a650, 0x456df50 and 0x456da50 each have nine memmove references.
The three deque growth functions call through 0x64e6510, 0x64e65f0 and
0x64e6620 to 0x43bc210, 0x43bbdb0 and 0x43bc590 respectively. All three
raw growth functions reach one 0x43bd550 counterpart.

Each 100-byte raw growth body doubles the capacity with LEA and selects
four when the doubled unsigned result is below five. Before calling
0x43bd550, R8D and R9D carry (8, 104), (8, 96) and (1, 32) respectively.
These agree with alignment and stride for the withdrawal record, the
digest and vote pair, and the digest and unit pair in this model. All
three check the returned tag against one and branch to the error handler
path before storing the new pointer and capacity. These constants are
unmasked and distinguish the three otherwise similar bodies.

This first group also covers insertion sorts 0x43752e0, 0x436bd90 and 0x4374530 plus
cleanup at 0x38f37b0 and 0x38f1c80. Thirteen of these bodies have LSDAs. The earlier
RELA, data, unwind, truncation, corruption and redirect checks apply.

| Selection | Raw equal bytes | Equal outside RELA | Four-byte fields |
| --- | ---: | ---: | ---: |
| Seven formerly short functions | 2387/2630 | 2354/2354 | 69 |
| First 30 FDEs, excluding recursive sorts | 11203/11914 | 11150/11150 | 191 |
| 28 distinct layouts, lowest VA per group | 10716/11391 | 10663/10663 | 182 |

### Which sorts do these promotions actually use?

The four promotions and collections lead through separate GOT slots to
four sort wrappers. Each row below follows one wrapper's direct E8 call.
Offsets are decimal displacements from the wrapper start to the first byte
of the four-byte operand. The recorded calls and the two rejected wrapper
bodies are in `sort_sites`. Every address below is an ELF VA.

| Wrapper + field | Drift sort | Slot → quicksort | Median | Scratch sort |
| --- | --- | --- | --- | --- |
| 0x36e48d0 + 178 | 0x3e18110 | 0x64e9ad8 → 0x426e410 | 0x435e9e0 | 0x43996f0 |
| 0x36e7bb0 + 187 | 0x3df07e0 | 0x64e9820 → 0x42ed490 | 0x4362340 | 0x437eb40 |
| 0x3700af0 + 158 | 0x3e1a630 | 0x64e9b00 → 0x42c87d0 | 0x435bd60 | 0x43775a0 |
| 0x36e3320 + 158 | 0x3df8160 | 0x64e98a0 → 0x42e26a0 | 0x4361b20 | 0x43b34e0 |

**Negative controls.** The first two wrappers have the expected 284 and
263 bytes. Their first error call operands are at +88 and +96 in the
node, +91 and +99 in the probe. Both calls still resolve through
0x64df498 and its counterpart. Reject both wrappers. The later drift
calls line up and have verified PLT32 fields, so they identify the
callees independently of the mismatch. The last two wrappers match.

All four drift functions use their respective quicksort slot four times.
Each quicksort uses that same slot once, calls back to its own drift sort,
and references one median and one scratch sort. All four reference the
same nine bytes at 0x7c95f1 (`mid > len`) and two compiler Locations
at 0x64840d0 and 0x64840e8. Both binaries resolve them to quicksort.rs
at 77:31 and 71:23. Each median has three self references. Only the
scratch sort at 0x43996f0 calls the four-element helper 0x4366b40.
Both calls resolve to one 690-byte body with four memcmp operands.

The last two rows have identical layouts in each of the four function
columns, with distinct addresses and slots. A self-recursive pivot
can pass in isolation under a different specialization. Binding the
opposite drift, quicksort slot, pivot or scratch sort at its caller
fails the comparison. The 0x36e3320 path is also covered by
RE-010-i3917-bridge-voter-vectors and serves as the twin control.
These are Rust library instantiations reached by the withdrawal probe.
No ownership or additional registered implementation bytes are inferred.

| Selection | Raw equal bytes | Equal outside RELA | Four-byte fields |
| --- | ---: | ---: | ---: |
| Recursive sort group, 17 FDEs | 24165/24791 | 24103/24103 | 172 |
| Sort group, 13 distinct layouts | 19151/19633 | 19105/19105 | 132 |
| Combined build, 47 FDEs | 35368/36705 | 35253/35253 | 363 |
| Combined build, 41 distinct layouts | 29867/31024 | 29768/29768 | 314 |

All 41 layouts require relocation qualification. Seventeen FDEs have
LSDAs. Six addresses overlap the policy comparison (the five map
parents and 0x43bd550). Existing comparisons also include 0x388d4b0,
0x451d640 and 0x388cc70. Do not add these totals to previous builds.
The library build changes other callers, including the 0x4351f60 sum and
0x36872c0 quorum. Bulk insertion, allocator implementations, other
indirect calls, vtables and component identity remain open. No new
registration or gate change. Next isolate the library boundary for the
seven calls while retaining the earlier sum and quorum layouts.

### Can the two wider wrappers match at the same time?

The second PIC experiment restores the original tracker probe's
`#[inline]` on the hybrid map iterator's `next` method in base.rs.
It leaves the tree arm outlined. The model, driver and compiler options
are unchanged. The `inline` object in ring.json contains these records,
with full source bytes in each `source` field. Offsets here are cumulative
within this second sequence only. The primary library bytes remain in
ring.bin. Both experiments use the same seven direct-call controls.

In the second image, the first error fields move to +88 and +96. Both
complete wrappers now compare, including their CFI and call-site tables.
All offsets below are decimal and refer to displacement fields relative
to the indicated ELF VA. Each wrapper has one error call before the
allocation and one after the drift call in instruction order.

| Wrapper | Error offsets | Drift call | Cleanup call | Cleanup callee |
| --- | --- | --- | --- | --- |
| 0x36e48d0 | 88, 229 | +178 → 0x3e18110 | +266 → 0x36d80d0 | +8 → 0x3da3970 |
| 0x36e7bb0 | 96, 234 | +187 → 0x3df07e0 | +245 → 0x36d59c0 | +46 and +142 → 0x3d86810 |

The 86-byte cleanup at 0x36d80d0 and its twin at 0x38f37b0 both reach
0x3da3970. The 192-byte pair at 0x36d59c0 and 0x38f1c80 both reach
0x3d86810. The second member of each pair is called from the corresponding
promotion. Swapping the two addresses in a pair at the wrapper fails the
destination check. Matching the cleanup in isolation cannot establish
which copy a caller uses.

The outer wrapper also calls 0x3da3970 at +186. Its +169 call reaches
0x4590880, and its +285 call leads to 0x3d8a730, which calls the same
0x4590880 at +91. Four calls from 0x4590880 lead to 0x452dd80. That
330-byte body and 0x3d86810 share 0x3911120 and 0x3909ff0 at +151 and
+279. Their +312 calls differ, reaching 0x4536a60 and 0x3d968f0 respectively.
Both 139-byte destinations now compare, including a single call field
at +119 to 0x3909ff0. Their probe symbols identify two copies of the
same L1Map cleanup for the empty voter type. The two direct caller
fields at +312 select distinct probe addresses. Exchanging either
destination at the caller fails even though the leaf layouts agree.

A further edge at 0x4590880+270 reaches 0x4533ad0. This 116-byte
cleanup reaches 0x452dd80 at +46 and +93, then references the unwind
resume import and the panic cleanup slot at +106 and +112. The three
newly followed bodies account for two layouts. The calls to 0x3911120,
0x3909ff0 and 0x393b100 remain references in this comparison.

| Second image | Raw equal bytes | Equal outside RELA | Four-byte fields |
| --- | ---: | ---: | ---: |
| Two wider wrappers | 477/547 | 471/471 | 19 |
| All 40 FDEs | 13175/14067 | 13095/13095 | 243 |
| 35 distinct layouts | 12237/13063 | 12163/12163 | 225 |

All 35 layouts require relocation qualification. Twenty-one FDEs have
LSDAs. The final pair of negative controls are the wrappers at 0x36e3320
and 0x3700af0. Each now measures 258 bytes against 266 in the target.
Their full probe bytes and both lengths are in `inline.short`. No image
in this experiment matches all four wrappers. The second image tests
the wider paths and overlaps the primary comparison. It supplies no
additive coverage or ownership claim. A remaining question is whether
the two narrow instantiations can retain their original code generation
in a separate compilation unit while sharing the map callers.
