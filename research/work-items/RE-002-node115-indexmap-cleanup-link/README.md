# RE-002 · IndexMap cleanup edges

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. This follows the [IndexMap drop comparison](../RE-002-node115-indexmap-drop-link/) and keeps its original results. Rebuild the same two programs from locked public sources. Resolve the remaining generic value-drop and allocation cleanup calls in 161 partial bodies, and recheck the two full trials. All 149 previously independent matches are excluded.

| Result | Callers | Bytes covered | Gain over unlinked | Shifted mismatches |
| --- | ---: | ---: | ---: | ---: |
| Independent placements without separate generic payload call | 29 | 7,040 | 879 | 239 |
| Independent caller placements with a separate unresolved payload implementation | 19 | 5,742 | 861 | 233 |
| Trials matching unmasked | 101 | 25,024 | 4,185 | 1,180 |
| Partial, still disagreeing | 13 | 2,966 | 432 | 119 |

The 48 independent matches include 47 earlier partials and the trial at 0x5b29240. They cover 12,782 bytes, gaining 1,740 versus the pinned registry or 299 versus the previous linked and partial archives. The previous trial at 0x179a4b0 has no new witness and is omitted. Neither trials nor helper bodies add independent coverage. The remaining 13 partials have 29 unresolved operands.

## Placement checks

* Exclude all 312 measured bodies before searching for overflow source locations. Besides the prior short-branch pattern, accept the compiler sequence with an extra comparison and conditional branch before the second address load. The displacements identify a previously verified pair and the same overflow GOT slot. Two such outside sequences supply additional evidence. Before and after sites must agree to upgrade a location.
* Enumerate whole FDEs for 14 cleanup templates and check their allocation, unwind and panic transfers. Some also invoke a separate drop function. The compiler symbol for those calls is shared between the measured caller and its cleanup. Every outside candidate must lead to a complete FDE disjoint from all 312 measurements. If two such calls occur within the cleanup, they must agree. The reported 462 candidates are outside witnesses only.
* The 191-byte and 124-byte cleanup families each have 14 ordered members. They form disjoint triples with preceding 120-byte members. Both corresponding caller families have the same order and the same repeated rank. Align the third caller family with that order by minimizing total distance with one omission. Record every cost and keep the unpaired case as a trial. A separate five-member family agrees by order and proximity. The ordering is an inference, tested by comparing complete raw callers. Every alternate same-template cleanup used as a control disagrees at its call field.
* For the 19 callers listed in `caller_only`, two separate call instructions in the corresponding **outside cleanup FDE** resolve the same compiler symbol to the same destination. Those calls cover the normal and unwind paths. Across those callers there are four different target payload FDEs. Their generic implementations differ from the synthetic source's fixed code or length. The negative evidence in `distinct_payloads` records source and target hashes, lengths, source relocation offsets and fixed-byte differences over the common length. Their identities and implementations remain unresolved.
* A nearest-only prediction for all 161 partials fails on 18 callers. The ordered assignment resolves five of those failures. The report retains all nearest predictions, including failures, and classifies every distance-only or unresolved-location success as a trial. All addresses are proposed without decoding any measured operand. The final archive comparisons use all raw bytes with no mask.

The scope remains the registered callers. No first-party, whole-crate or whole-node credit is implied.
## Replay

Use Rust 1.95.0, Python 3.14, pyelftools 0.33 and Capstone 5.0.7. Run from the repository root and repeat in a separate build directory. Neither executable is run.

```sh
set -e
packet=research/work-items/RE-002-node115-indexmap-cleanup-link
vd=research/work-items/RE-002-node115-wave20-vendored-deps-census
(cd "$packet" && sha256sum -c MANIFEST.sha256)
tmp=$(mktemp -d)
target=x86_64-unknown-linux-gnu
git show ad44ac2fb4e44a55188ce134e288f31c3870ca89:research/byte-windows.json > "$tmp/registry.json"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked -j1 --release \
  --manifest-path "$vd/harness/Cargo.toml" --target "$target" --target-dir "$tmp/build" \
  -p hl_w20_vd_binb -p hl_w20_vd_bin
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$vd" "$tmp/build/$target/release/deps"
```

## Registry replay

Applying these direct results and the [drop results](../RE-002-node115-indexmap-drop-link/)
stopped the original Wave 20 verifier at `registered Wave-20 windows
differ from the merge plan`. The fixed placement list had no entries
for the vendored IndexMap cohort. Replay now checks the two archive
hashes, the old source hashes and the complete raw matches. It selects
only records whose fields are all direct, rejecting every trial for
registry purposes. This preserves 8,489 registered Wave 20 windows
and 839 skipped duplicates. The two packets provide 149 and 48 direct
matches respectively, covering 39,304 bytes in total.
