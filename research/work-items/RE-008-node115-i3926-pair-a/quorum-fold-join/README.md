# RE-008 #3926 · Which stake reductions survive integration with both vote rules?

Consensus, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e7fa47f7ab740f0f73e47821bd3cf6e97decd61f. MIT.
The sibling quorum-weight-join matched three complete bodies with real
reductions, but its selected and total folds measured 964 and 690 bytes.
RE-008-node115-validator-weight-folds already matches both separately.
This experiment follows the actual vote archive calls into those operations.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0, Python 3.12,
pyelftools, Capstone and GNU binutils. Only rebuilt Rust tests execute.

```sh
p=research/work-items/RE-008-node115-i3926-pair-a
y=$p/quorum-fold-join
w=$(bash "$p/quorum-drain-archive/build.sh")
bash "$p/quorum-weight-join/build.sh" "$w"
bash "$y/build.sh" "$w"
python3 -B "$y/check.py" "$w" > "$w/result"
cmp "$w/result" "$y/trace.log"
for v in total selected; do "$w/a/$v/cases" --test-threads=1; done
```

The checker reruns the sibling baseline. join.py specializes the existing
MIT Selected iterator to the probe Address and 64-bit usize. A miss skips
the key. The last reference is explicitly represented, removing the earlier
black_box on misses. Saturation uses overflowing_add with saturating_add
on carry. Both builds pass 104 ring/tree cases each including strict ties,
saturation and missing keys. tests.log has the offline results. Two runs
in separate scratch directories reproduced trace.log. Each build compares
both archives and every extracted object across two passes.

## Evidence and comparison

Original ELF VAs. Each row uses a separate base build with PIE, checked
overflow, import limit 100 and the same six-unit vote crate. Lengths are
complete STT_FUNC sizes. Target sizes come from readelf FDEs.

| build | base units / inline threshold | stake predicate | selected | total |
|---|---|---:|---:|---:|
| #115 | unknown | 365 | 515 | 669 |
| total, iterator in submodule | 4 / 225 | 365 | 1021 | 669 |
| selected, iterator at root | 8 / 160 | 358 | 515 | 659 |

Both preserve the raw 798-byte 0x28aa050 caller and 511-byte 0x2738a80
count body and their relocation vectors except for two drain name suffixes
in selected. The initial strict symbol check failed there. Both renamed
symbols resolve to the same raw drain bytes as the baseline. The total
build preserves the raw stake predicate at 0x4d3e1a0 and all four operand
positions, types and addends. Its +320 reference resolves to the compiled
total fold. The selected build lacks the first location LEA and uses +113
for the selected fold. No exact predicate result in that build.

* Total 0x4e406f0..0x4e4098d matches 653/669 raw and 669/669 placed.
  Four references bind two navigate.rs records and unwrap_failed.
  The first location lookup failed because the compiler references another
  archive object and the path has a nonzero offset in its string pool.
  Following both symbols verifies the complete records and path.
* Selected 0x4e44c00..0x4e44e03 matches 499/515 raw and 515/515 placed.
  Three tree steps, memcmp and the ring lookup account for five fields.

All fields use S-4-P with the checked target destinations, no masks.
All 1,184 individual low-bit flips failed equality. No truncation or
credit for unequal lengths. trace.log retains raw and placed comparisons.
The selected build's tree step is 502 versus 534 and its ring helper is
a five-byte trampoline versus 459. Local stake source locations remain
different. No claim of simultaneous identity, recursive helper closure,
runtime behavior, additional registration credit or gate advancement.
Next isolate the tree-step inlining decision in the total configuration
while retaining the cross-unit caller location.
