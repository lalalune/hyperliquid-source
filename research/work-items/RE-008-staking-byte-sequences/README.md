# RE-008 #3928 · Staking byte-sequence visitors

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Registration against 930ad57561

Main already covers ten baseline visitors, nine in harness-rematch-01
and 0x1841ea0 in exact-copies-differing-callees. The rust-core-p02-state-drops
shard covers 0x18a60e0. The foundation-map-drop-visit-seq shard
now holds both map twins at 0x183a3b0 and 0x2fc07d0. Replay checks
the extents and hashes of all thirteen controls. Only record 13
(zero-based) enters fp-staking with its original relocation pointer.

The increment is one relocation-qualified FDE at 0x183a8b0,
1,310/1,442 equal raw positions, 35 relocation fields and
1,302/1,302 equal unmasked positions. Its CFI stream (63 bytes)
and LSDA (100 bytes) match. The 14-body totals below describe
the experiments only.

## Baseline question

Static comparison only. At 8d937f7e7f the staking shard covered the calling
MessagePack readers but lacked these ten direct callees. Can the existing
[vote-tracker](../RE-008-alt-vote-trackers/harness/l/src/lib.rs) and
[global-vote](../RE-008-alt-global-votes/harness/l/src/lib.rs) Rust harnesses
explain their full FDEs and exception paths?

## Evidence

All numbers below are unrebased ELF VAs. The caller E8 instruction resolves
to the start shown. The diagnostic is a target pointer/length pair whose
R_X86_64_RELATIVE addend points at the exact compiler string
`struct NAME with N elements`. This distinguishes the three-field
ValidatorState from the two-field record with the same name.

| Call site | FDE [start, end) | Record | N |
|---|---|---|---:|
| 0x1a67a71 | 0x1807ff0..0x18083be | ValidatorState | 3 |
| 0x1ad7682 | 0x18344d0..0x1834bcf | Proposal | 7 |
| 0x1b0ac94 | 0x1840660..0x184081d | L1VoteStakes | 2 |
| 0x1c245f5 | 0x1841ea0..0x18421e0 | ActionTracker | 4 |
| 0x1977f34 | 0x184f210..0x184f451 | CValidatorStakes | 3 |
| 0x1a6d66b | 0x1863120..0x18635fa | CValidatorProfile | 6 |
| 0x3246ec1 | 0x2f8c880..0x2f8cc4e | ValidatorState | 3 |
| 0x32f5735 | 0x2fc03c0..0x2fc07c7 | EpochTracker | 5 |
| 0x319a64b | 0x2fea4a0..0x2fea97a | CValidatorProfile | 6 |
| 0x334fa8d | 0x2fead60..0x2feb16a | PendingWithdrawals | 2 |

The compiler instantiates visit_seq with SeqDeserializer over copied u8s
and rmp_serde::decode::Error. For example at 0x1840660 the null or empty
iterator reaches invalid length 0 at 0x1840696. A successful first
decode at 0x18406d9 followed by exhaustion reaches invalid length 1 at
0x1840793 and cleans up the first result. Otherwise the second byte is
zero-extended and converted to f64 at 0x1840755..0x1840761, consistent
with vas then qsf. This is the byte-sequence path only.

## Comparison and limits

Two separate ThinLTO builds of each harness gave identical records and
eight distinct source bodies (7,926 B). Ten disjoint FDEs total 10,142 B,
with 9,179 raw
equal positions, zero fully raw-equal windows and ten relocation-qualified.
The repeated ValidatorState and CValidatorProfile bodies reuse source offsets.
EpochTracker uses the global-vote build. Its CSigner and H160 BTreeSet
specializations both match 0x2fc03c0, including the CFI and LSDA. We
retain both symbols and count only the CSigner candidate. The precise
key type remains unresolved. PendingWithdrawals has first and second
element calls at 0x2feaddf and 0x2feae6e with different targets. The
invalid-length call at 0x2feafe1 takes 1, following the initial successful
queue decode. Its cleanup includes 0x300d740 on the unwind path.

census.json records the ET_REL symbols, all 254 four-byte masks (PC32,
PLT32 or GOTPCREL, addend -4), observed destinations and FDE/LSDA data.
All 9,126 unmasked positions agree. The 90 direct helper references hit
registered complete FDEs, with consistent destinations per symbol within
each cluster. The eleven unwind calls target _Unwind_Resume@plt. The 56 GOT
references resolve to FDEs. Twenty-five Location references identify
serde_core/src/de/value.rs line 1096 column 17. The 36 diagnostic pairs
share vtable shape (size 16, alignment 8, first method 0x5c4f180).
FDE instruction bytes after augmentation and 624 bytes across the compiler
exception-table sections agree verbatim. This excludes CIE/personality and
the relocated addresses themselves.

These are observed bindings. Independent linker placement, full vtable
semantics, helper type arguments, cross-component ownership of vote
trackers, runtime behavior and the complete staking denominator remain
open. No gate change. The initial comparison excluded the 1,280 B EpochTracker pair at
0x183a3b0 and 0x2fc07d0. The global-vote set of User yielded 1,274 B,
so neither target is counted here.

## Replay

Run at repository root on Linux x86-64 with rustc 1.95.0, Python 3.12.3,
pyelftools 0.33 and the harness's locked dependencies cached. The binaries
are compiled only. offline.log contains both sets of comparisons. Negative controls
shift the target start, shorten the object, change the first opcode and
omit each relocation mask individually. A preliminary single-object build
without ThinLTO gave 805 B for CValidatorStakes versus 577 B and 670 B for
L1VoteStakes versus 445 B with a reduced set of roots. It was excluded.

```sh
p=research/work-items/RE-008-staking-byte-sequences
h=research/work-items/RE-008-alt-vote-trackers/harness
g=research/work-items/RE-008-alt-global-votes/harness
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" CARGO_BUILD_JOBS=4
for d in vote repeat; do
  export CARGO_TARGET_DIR=$PWD/work/target-$d
  (cd "$h" && cargo +1.95.0 build --profile release --offline --locked)
  gd=stake
  if [ "$d" = repeat ]; then gd=global-repeat; fi
  (cd "$g" && CARGO_TARGET_DIR="$OLDPWD/work/target-$gd" cargo +1.95.0 build --profile release --offline --locked)
  out=$(mktemp -d "$PWD/work/stakes-XXXXXXXX")
  mkdir "$out/g"
  cp -R "$g" "$out/g/"
  patch --fuzz=0 -p1 -d "$out" < "$p/epoch.patch"
  sed -n '/^--- a\/g\//,$p' "$p/diagnostics.patch" | patch --fuzz=0 -p1 -d "$out"
  patch --fuzz=0 -p1 -d "$out" < "$p/set.patch"
  (cd "$out/g/harness" && CARGO_TARGET_DIR="$out/g/build" cargo +1.95.0 build --release --offline --locked --config 'profile.release.package.alt_state_decode.codegen-units=16')
  python3 -B "$p/census.py" "$CARGO_TARGET_DIR/release/deps" "work/target-$gd/release/deps" "$out/g/build/release/deps"
done
objdump -d -Mintel --start-address=0x1840660 --stop-address=0x184081d artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2fead60 --stop-address=0x2feb16a artifacts/node/115/hl-node
objdump -d --start-address=0x63f0a50 --stop-address=0x63f0a60 artifacts/node/115/hl-node
readelf -rW artifacts/node/115/hl-node | grep _Unwind_Resume
python3 -B -m unittest -v tests.test_alt_state_decoders_115.VoteTrackers tests.test_alt_state_decoders_115.GlobalVotes
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

To regenerate, run `python3 -B "$p/census.py" work/target-vote/release/deps work/target-stake/release/deps "$out/g/build/release/deps" --write`,
then `python3 -B "$p/register.py"` and `make catalogue`. The packet adapter
runs register_census_delta and shard_registry on the staking delta so
other inline registrations stay in place. At a2c025de98, re-sharding the
whole staking file also emitted action-wire and exchange shards, blocking
the single-shard check. Apply the sharder just to the census delta and
retain every existing row in its original shard.

## Following the error messages

The ten baseline bodies also provide a control for the limits of a
relocation-qualified comparison. With the harnesses at b4817022ae, all ten
matched but **eight of 27 diagnostic paths disagreed**. The following
changes are confined to copies of those harnesses in work/. The historical
builds, registered bytes and their negative results stay available.

| Caller instruction | Invalid-type helper | Expected vtable | Formatter | Literal VA | Baseline → node #115 |
|---|---|---|---|---|---|
| 0x18406d9 | 0x2d46740 | 0x6450238 | 0x2d4a770 | 0x7c850f | a map → tuple struct L1ValidatorStakes |
| 0x2fc04fe | 0x4524ba0 | 0x648f080 | 0x452a1c0 | 0x7d3a30 | tuple struct EpochPeriod → tuple struct NRounds |
| 0x1808063, 0x1834699, 0x184f2f2 | 0x27274f0, 0x27269f0, 0x2728570 | 0x6438538, 0x6437b98, 0x64390f8 | 0x2772ff0 | 0x5f7437 | a map → a map or a sequence of tuples |
| 0x2f8c8f3, 0x2feaddf, 0x2feae6e | 0x35fe3c0, 0x35fe640, 0x3601330 | 0x6465840, 0x6466b00, 0x6466340 | 0x36cce90 | 0x79dccb | a map → a map or a sequence of tuples |

These are observed strings and unrebased ELF VAs. A derived newtype around
the validator map, a separate nonzero round count type and a revised map
visitor expectation explain all eight. The messages constrain the wire
names. They cannot distinguish a Serde rename from the original Rust name
or prove the wrapped representation. The period and map messages also
do not settle the key ambiguity at 0x2fc03c0.

Run `bash research/work-items/RE-008-staking-byte-sequences/replay-diagnostics.sh`
from repository root with the toolchain above. It builds the baseline once
and applies diagnostics.patch independently twice, using offline locked
dependencies and four jobs. Each run checks the complete JSON including
symbol names, body hashes, VAs, call sites, and the raw template bytes.
See diagnostics.log for the compact results. The patch is an implementation
experiment only. No captured code runs.

chains.py follows 36 direct calls to 27 helpers (3,206 bytes). At each
helper's first PC32 field it checks the null drop pointer, zero size and
alignment one in both objects, then follows the object R_X86_64_64 and
target RELATIVE entries at +24 to 23 distinct 25-byte formatters. Their
PC32 fields at +14 and immediate lengths at +19 independently select the
literal slices. It checks the other four helper operands against the
invalid-type template and three support functions per path (five distinct
target FDEs, 1,045 bytes). All 55 distinct downstream FDEs match after the
correction, with two raw-equal 16-byte shims and 53 relocation-qualified bodies. See before.json and after.json for [offset, kind, resolved
VA] fields. Kinds 2, 4 and 9 each mask four bytes with addend -4, with the
VA for 9 naming the GOT slot. The visitor and helper object body hashes
are unchanged across the correction. Shifted, truncated and mutated bodies,
missing masks and shifted, truncated or changed matching literals fail
the controls.

These downstream checks bind the callers' edges, including references
outside this lane. They add no separate windows or component ownership
claims. Support functions' own outgoing targets, downstream unwind data,
independent placement and the remaining staking paths are still open.

## CValidatorStakes cleanup at 0x18a60e0

At 1183c359e4, RE-001-node115-function-owners/owners.tsv.gz listed
0x18a60e0 as unknown. The cleanup reached from the CValidatorStakes
decoder now has a matching Rust implementation. The attribution uses the
0x1977170 caller (direct E8 at 0x1978a39 and 0x1979113), the reviewed
EpochTracker callers at 0x183a3b0 and 0x1b95190, and the layout from the
global-vote harness. cleanup.py checks ten call sites in these three
FDEs. This narrows the 1,280-byte EpochTracker lead to the stakes layout.
The two matching callers are covered below.

The target loads the word at +16. Negation overflow selects the tree
branch at 0x18a60f6, while zero skips the free. Otherwise it multiplies
capacity by 40 and calls through 0x64df4a0. At 0x18a6117 the second tree
starts at +48. The loop calls 0x2447f90 at 0x18a6186 until a null result.
If dropping the first tree unwinds, 0x18a619b drops the second tree via
0x246e3a0 before resuming. These observations agree with a 16-byte
optional count, a 32-byte ring/tree store with 20-byte keys and two
64-bit stake fields, then a 24-byte ordered set. Field names and exact
types remain inferences. The allocator model comes from the MIT
RE-008-node115-lifecycle-vec-from-btree-iter probe.

| FDE [start, end) | Candidate | Equal raw positions | Fields | CFI bytes | LSDA bytes |
|---|---|---:|---:|---:|---:|
| 0x18a60e0..0x18a61b8 | drop_in_place of CValidatorStakes | 195/216 | 6 | 31 | 32 |
| 0x246e590..0x246e8e1 | drop_in_place of BTreeMap | 825/849 | 6 | 87 | 16 |
| 0x2447f90..0x244833a | dying_next | 906/938 | 8 | 59 | 20 |
| 0x246e3a0..0x246e42b | drop_in_place of BTreeSet | 135/139 | 1 | 27 | 0 |

All four rows have existing registrations. Two clean compilations produced
the same four relocation-qualified bodies, 2,061/2,142 raw positions
and all 2,058 unmasked positions equal. The same four-byte masks
and corruption controls as above apply. The two-codegen-unit object
contains all three direct tree callees. Their local section relocations
identify the compared symbols. The set cleanup also calls the same
dying_next. The remaining fields check _Unwind_Resume@plt, GOT targets
for sdallocx, panic_in_cleanup and unwrap_failed, and both navigate.rs
Location records including source path, line and column (600/48 and
198/39). CIE, personality, independent placement and deeper external
callees remain open. No count for the other decoder cluster.

The two exported drop pointers and set iteration in cleanup.rs retain
generic instantiations without invoking them. With one codegen unit the
body still has 216 bytes but branches differently at offset 20. With
eight units the root matched but the two larger tree helpers differed
at 14 and 766 unmasked positions respectively. These are compiler
experiments, not evidence of original compiler options. Replay the
two-unit builds and one-unit control with the census.py command above.
See cleanup.log and the 0x18a60e0 record in census.json for comparisons,
all masks, raw helper bytes and exception records. To inspect the frame
directly run the following from the repository root.

```sh
objdump -d -Mintel --start-address=0x18a60e0 --stop-address=0x18a61b8 artifacts/node/115/hl-node
```

## EpochTracker with validator stakes

The second field separates two initially similar candidates. From
0x183a3b0 the call at 0x183a4cc reaches 0x27700f0, whose vtable
at 0x6439558 selects 0x2773fb0 and the diagnostic at 0x7c8573,
`struct CValidatorStakes`. In contrast the next visitor at 0x183a8b0
calls 0x264cb00, which leads via 0x6435b30 and 0x26a13f0 to
`a sequence` at 0x5f3f65. A 1,274-byte User set was the wrong lead for
the 1,280-byte functions. The stakes specialization previously emitted
1,417 bytes with a different inlining decision.

Adding uses of the map and stakes drop functions and consuming one set
iterator item in the separate global-votes harness exposes the following
two matches. epoch.patch adds these compilation contexts. The global-votes
part of diagnostics.patch retains the NRounds spelling. The objects use
the same locked dependencies. These probes exercise compiler decisions
only. No extra probe roots are attributed to the node.

| E8 site | Target FDE | Raw positions | Four-byte fields | CFI | LSDA |
|---|---|---:|---:|---:|---:|
| 0x1b95cf6 | 0x183a3b0..0x183a8b0 | 1,148/1,280 | 35 | 59 | 88 |
| 0x322b9c6 | 0x2fc07d0..0x2fc0cd0 | 1,145/1,280 | 35 | 59 | 88 |

Both share one compiled source offset. Each has two cleanup references
at field offsets 985 and 1,247. The first pair binds to 0x18a60e0.
The second binds to a different **314-byte** FDE at 0x302e530 outside
this lane, so the 216-byte cleanup proof does not transfer there.
The operand checks for the other callees establish destination addresses
and extents only. In particular they do not repair the existing alloc
mismatch at 0x24fed70.

The expanded census totals 13 disjoint FDEs, 12,918 target bytes, 11,667
equal raw positions, 330 relocation fields, 11,598 equal unmasked positions
and 832 matching LSDA bytes. All 13 are relocation-qualified. The three
new windows add 2,776 target bytes. Library callees are excluded. At
1183c359e4 the ownership table treats ActionTracker and PendingWithdrawals
as split leads. The allocation follows their existing decoder packets,
pending component review. No gate change.

## Set-valued EpochTracker at 0x183a8b0

The adjacent FDE [0x183a8b0, 0x183ae52) is reached by E8 at
0x1c38ac5 inside 0x1c37fa0. Its second field goes to the sequence
diagnostic above. The cleanup calls dying_next at 0x2447f90 and
uses a 32-byte row stride, consistent with Round plus an ordered set.
set.patch makes the harness consume a signer set and two round-keyed
maps by value. This changes the inlining of generic collection cleanup.
The added calls are compilation contexts only.

Without these contexts the User and CSigner visitors measured 1,274
and 1,031 bytes respectively. Two fresh builds with them gave the
same 1,442-byte visitor for both types. The 35 four-byte fields cover
all differences. 1,310 raw positions and all 1,302 unmasked positions
match. The 63-byte CFI stream and 100-byte LSDA agree. The alternative
symbol and its edges are retained in census.json. The key type is
ambiguous even with these checks. This FDE counts once.

set.log records the full replay with the updated commands above.
All prior 13 records and source bytes reproduce unchanged. The packet
now contains 14 distinct target windows (14,360 bytes), 12,977 raw
equal positions and 365 four-byte relocations. Every window requires
relocation qualification. The new comparison does not establish
placement, key ownership, callee closure or full staking identity.
Next inspect how the 0x1c37fa0 caller decodes keys on its normal
map path to distinguish these layouts.

## Catalogue validation

On 6190e92a5d, the five-window staking registration passed the catalogue
check but failed test_dependency_bytes_do_not_count_as_first_party.
The dependency added by ad48e941f3 uses the label "partial". Replayed
`python3 -B research/work-items/RE-010-p15-trailing-stop-content-partial/compare.py`
and `python3 -B -m unittest tests.test_trailing_stop_content_partial_115`.
The catalogue test now checks that specific label and exact unmasked
difference at offset 6079. All unmatched rows still count as failures
of byte identity. No change to that dependency, its owner or its evidence.
