# RE-002 · additional Serde visitor table references

[96 whole FDEs](linked-code.bin) match all 11,192 bytes of Linux x86-64 #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. These are separate from the [direct sibling results](../RE-002-node115-rmp-visitor-peer-link/). Of those 96, 95 were present in `c1b3613e6` and improve from 9,270 to 11,065 equal bytes (+1,795). They cover 75 wave 13 JSON, 19 wave 20 A and one ThinLTO wave 5 record. The additional 127-byte function at `43df170` lies outside the previous registered ranges.

## Test population and independent predictions

The earlier sibling experiment reserved 196 references, found no usable group for 82 further methods and rejected one. This [comparison](linked-comparison.json) targets those 278 reserved and ungrouped methods. The previous rejection is unchanged. Compile the original templates, check the registered source digests and FDE spans, and remove all 914 candidate methods from the search for outside callers.

| Rule | Correct bodies | Exact bytes | Rejected bodies | Unequal bytes in rejected bodies |
| --- | ---: | ---: | ---: | ---: |
| Two independent endpoints | 38 | 4,386 | 0 | 0 |
| Indirect dispatch | 35 | 4,007 | 1 | 2 |
| Nearest single endpoint | 23 | 2,799 | 138 | 247 |

* The [method runs](../RE-002-node115-serde-visitor-runs/) use complete adjacent functions of one visitor method, accounting for 16-byte alignment. Both endpoints must be from the earlier Serde census outside all 914 candidates. Require identical destinations for the formatter, display thunk, message and error constructor. Their Expected vtables must be exactly 32 bytes apart per step. Each interpolated table has a dynamic pointer to a formatter FDE. Thirty-seven interpolated tables represent zero-sized types and one records a 24-byte type with alignment eight.
* The [indirect dispatch search](../RE-002-node115-serde-visitor-got-link/) connects outside callers to numeric decoders through their GOT slots. Use a single boolean visitor in that decoder to bind the sibling. For 17 of the 36 predictions the boolean binding is computed by the first rule, with no access to the boolean method's measured displacements. The remaining reference functions stay outside the predicted set.
* Where neither rule applies, try one lower-confidence extrapolation from the nearest outside-census endpoint in the same run, breaking ties toward lower addresses. Require a zero-sized, alignment-one target vtable and an executable formatter. This predicts poorly. The report preserves **all 138 failures** of that rule. No alternative is selected by comparing against the measured function.

All predictions are frozen before comparison. The final comparison uses no masks. Shifting the destinations by eight bytes rejects each of the 480 successful fields and changes 495 bytes. Of the 278 candidates, 139 rejected bodies, 18 reserved references and 25 without a prediction remain open. The rejected predictions include every predicted byte, the differing offsets and the witness locations.

## Offline replay

Follow the [sibling build](../RE-002-node115-rmp-visitor-peer-link/README.md#offline-replay) through the four MessagePack and one layout harness builds. Keep its shell variables. The same locked crates, Rust 1.95.0, Python 3.14, Capstone 5.0.7 and pyelftools 0.33 are used here. No compiled executable is run.

```sh
packet=$r-rmp-visitor-runs-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -B "$packet/rebuild.py" "$tmp/target/$target/release/deps" \
  "$tmp/layouts/$target/release/deps" "$tmp/baseline.json"
```

The paired offline replays produced identical digests.

```text
187f6e0eacba3a304cf247600958c17a183f0133497a093c59f99a5483f55f60  linked-code.bin
e0cea6f7eb6e1b1e9006d4e1268e427cd732536529dc7af72745200958f61b1c  linked-comparison.json
```
