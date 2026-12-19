# RE-005 #3912 · Numeric visitors in five buffered VoteGlobalAction readers

Action-wire, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 244dc83062. Static comparison only. Which numeric visitors
do these ten Serde Content readers call, and where do the rebuilds diverge?

## Evidence

The two callers at 0x4689590 (rmp_serde error) and 0x4684ce0
(serde_json error) call these FDE starts directly. The caller names
and error contexts follow [the buffered vote evidence](../RE-001-node115-set-bole-content/).
The check reads the calls, expectation strings, numeric calls, vtable
slots and formatter literals from #115. See offline.log for exact sites,
exclusive ends, FDE and LSDA VAs, hashes, branch bytes and edge results.
All coordinates are ELF virtual addresses or decimal offsets within a body.
Lengths are compiled/target. Each suffix follows SetPerpDex.

| Variant | MP reader | JSON reader | Numeric callees MP / JSON | Expected text |
|---|---|---|---|---|
| TransferLimits | 0x3adbc20 4657/4650 | 0x3b1cc30 3590/3593 | 0x396fb20 / 0x396ef80 | u64 |
| OpenInterestSzCapPerPerp | 0x3b23030 3796/3798 | 0x3b019d0 2951/3055 | 0x396fb20 / 0x396ef80 | u64 |
| OpenInterestCap | 0x3b26da0 3796/3798 | 0x3ac23f0 2951/3055 | 0x396fb20 / 0x396ef80 | u64 |
| DailyPxRange | 0x3aeef40 3809/3811 | 0x3afb0b0 2944/2946 | 0x396f350 / 0x396f780 | a nonzero u64 |
| MaxNUsersWithPositions | 0x3ad8650 3796/3798 | 0x3b179b0 2951/3055 | 0x396f0f0 / 0x396f9b0 | usize |

24 numeric calls reach six helpers. Vtables 0x6472be8, 0x6472c08
and the pair 0x646cef0 / 0x6473be0 point at +24 to 0x38db960,
0x38db760 and 0x38db9e0 respectively. Each 25-byte formatter loads
its literal at operand +14 and length at +19. On the object side the
checker follows the numeric symbol, data relocation and vtable relocation
to the compiled Expected::fmt. The three formatters agree on all 21
fixed bytes each, and on their literals. Five of six numeric helper
bodies agree outside relocation fields. The u64 MessagePack build is
610 bytes against 595.

## Implementation and controls

build.sh copies the independent Rust model from
src/node115-alt-trading-action-deserialize into work/. Both builds
retain the Asset key and selected destructor probes from
[the vote drop experiment](../RE-005-i3912-vote-drop-options/).
The range build changes only the two numeric parameters relative to
control. It uses Unvalidated<NonZeroU64> for DailyPxRange.r and
Unvalidated<usize> for MaxNUsersWithPositions.m. This is an inference
about the inner types. The original wrapper spelling, units, business
limits and acceptance of actual messages remain open. These observations
extend [the direct readers](../RE-005-action-readers-1874630/) to
buffered decoding. The shared model is unchanged.

The all-u64 control gives 3796 and 2951 for DailyPxRange. Both numeric
callees fail by length. The user-count JSON control agrees with
0x396f9b0 on 294/294 fixed bytes but its formatter has length 3 instead
of 5. Conversely the usize build agrees with 0x396fb20 on 487/487
fixed bytes but carries the wrong vtable. Both substitutions are rejected.
The latter object has SHA-256
faa2a29a036b88f3e1bdc5602d9720f875a7e600b5e78755c45fd7207cf62a6d,
also the 595 bytes at offset 2301 in RE-002-node115-deps-wave-newtypes/bodies.bin
used for both 0x396f0f0 and 0x396fb20. The common text hash cannot
distinguish these two instantiated visitors. This observation concerns
the referents in this build. The earlier object's own vtables remain untested.
Other controls reject shifted and overrun fields, wrong variants and reversed tables.

## Comparison and limitations

All ten complete FDEs (35,559 bytes) have unequal extents. No aligned
reader score, registration, new helper credit or gate change. The
following diagnostics keep the discrepancies visible.

* In seven readers all instructions outside one cleanup block have
  matching encodings except local branches and recorded object operands.
  The checker maps each direct local branch to the corresponding instruction
  and verifies jump tables, strings and byte constants. At 0x3adbc20
  the jump at +4461 changes from near to short. The guard also reloads
  a stack word differently. The other six differ locally in the flag test.
* The target combines a comparison against 0x8000000000000001 with a
  flag byte, compares the result to one and skips deallocation on
  inequality. The doubled-capacity zero test excludes zero and 2^63.
  The rebuild tests flags directly or via bit zero. The truth-table
  control covers seven capacity boundaries and all 256 flag bytes.
  Testing a whole byte differs for nonzero even flags. Equivalence
  requires Boolean flags on those paths. No runtime values are assumed.
* For these seven, CIE and CFI bytes agree under the repository frame
  reader. LSDA bytes differ. All 231 call-site entries agree after mapping
  both interval endpoints and the landing pad by instruction, with unchanged
  action numbers and table tails. This does not place personality pointers.
* The log separates the 28 distinct helper edges by symbol and target.
  26 bodies agree outside four-byte PC32, PLT32 and GOTPCREL fields.
  0x396fb20 and the 779/811 vote destructor at 0x3b638e0 remain unequal
  here. The latter has an independent rebuild in the vote drop packet.
  Nine opaque data addresses, seven GOT slots and the unwind PLT entry
  are listed separately. Final placement, all nested referents and
  transitive identity remain open. The three 104-byte JSON deficits
  have only the variant and numeric path checked. Next isolate their
  stack allocation and invalid-type paths.

## Reproduce

Linux x86-64, Python 3.12.3 with assertions, Capstone 5.0.7,
pyelftools 0.33, Cargo and rustc 1.95.0. Run from the repository root.
No captured execution. The two clean object sets share locked dependency
output. build.sh uses 16 codegen units, opt-level 3, overflow checks,
ThinLTO and import limit 200. range.json and control.json retain full
object bytes in hex, relocation records, helper operands and reader
unwind data. Only path-dependent .llvm numeric suffixes in symbol names
are removed for replay. No machine bytes are rewritten.

```sh
p=research/work-items/RE-005-i3912-dex-vote-readers
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 RUSTFLAGS="-C save-temps" cargo +1.95.0 build --jobs 5 \
  --target-dir work/deps79 --target x86_64-unknown-linux-gnu --offline --locked --release \
  --manifest-path research/work-items/RE-010-alt-action-deserializers/harness/Cargo.toml --bin alt-action-harness
for i in a b; do
  bash "$p/build.sh" work/typed80$i work/deps79 range
  bash "$p/build.sh" work/run80$i-control work/deps79 control
  python3 -B "$p/check.py" --build work/typed80$i work/run80$i-control >work/replay80$i.log
  cmp work/replay80$i.log "$p/offline.log"
done
python3 -B "$p/check.py" >work/replay80.log
cmp work/replay80.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use new output directories for both builds. Add --write to the first
comparison to regenerate the two JSON files. The last three commands
replay the stored records without rebuilding.

## Follow-up · paired integer helpers

The 610/595 gap at 0x396fb20 closes in a separate build. Using one
codegen unit for the model and harness preserves both Expected vtables
and emits 595 bytes for each MessagePack integer visitor. This also
distinguishes the two 354-byte JSON visitors. These are previously
registered generic helpers. No new windows. The one-unit build changes
inlining and worsens reader lengths, so it does not replace range.json.

| Numeric VA | Visitor | Raw | Fixed | Five PC32 operands to vtable |
|---|---|---|---|---|
| 0x396fb20 | u64 | 494/595 | 487/487 | 0x6472be8 |
| 0x396f0f0 | usize | 495/595 | 487/487 | 0x6472c08 |
| 0x396ef80 | u64 | 297/354 | 294/294 | 0x6472be8 |
| 0x396f9b0 | usize | 297/354 | 294/294 | 0x6472c08 |

The named source functions in each pair have identical text. Swapping
the visitors breaks all five vtable operands and the formatter literal.
paired.py follows both named and section-symbol relocations to the
formatter. Its 32-byte object vtable check compares the unrelocated
storage before resolving slot +24. The two 25-byte formatters agree on
21 fixed bytes each. CIE, CFI and LSDA comparisons pass for these six
FDEs including absent LSDAs on the formatters. Personality addresses
and final placement are open.

Seven of eight supporting symbols agree outside their own fields.
The one-unit Content destructor at 0x3b62630 has 20 fixed differences.
Five local recursive calls in that object reach a different 445-byte
body at 0x3d91100 in #115. The 16-unit build has relocations on those
calls and agrees on 385/385 fixed bytes at both destinations. This
explains the mismatch without adding masks. The unwind import, nested
relocations and indirect targets remain separate gaps.

From the repository root, after the dependency build above, use fresh
directories. The second extraction and offline replay must agree with
the first. Add --write after the first directory to regenerate paired.json.

```sh
p=research/work-items/RE-005-i3912-dex-vote-readers
sed 's/-Ccodegen-units=16/-Ccodegen-units=1/' "$p/build.sh" >work/cgu80.sh
for d in work/unit80 work/unit80b; do
  bash work/cgu80.sh "$d" work/deps79 range
  python3 -B "$p/paired.py" "$d" >"$d.log"
  cmp "$d.log" "$p/paired.log"
done
python3 -B "$p/paired.py" >work/replay-paired80.log
cmp work/replay-paired80.log "$p/paired.log"
```
