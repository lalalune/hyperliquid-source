# RE-002 · Predicting placements of Serde visitor methods

The independently compiled `serde_core 1.0.229` default methods match 21,052 complete Linux x86-64 node #115 FDEs after placement, totaling 2,482,181 bytes. Their unlinked objects matched 2,083,948 positions. This comparison adds 398,233 raw-equal positions within the existing foundation dependency ranges. The input ELF SHA-256 is `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The starting registry is `1be086991fa0c2cfed7c72961074473ba3140f56`.

## What the caller predicts

The [defaults census](../RE-002-node115-serde-core-visitor-defaults-census/README.md) and [layout census](../RE-002-node115-serde-core-visitor-layouts-census/README.md) identify 28,184 candidate methods from 768 compiled shapes. Each has five four-byte ELF fields. A dispatch routine calling multiple default methods on the same visitor should reuse its expected-value vtable, formatters, format data and error constructor. Inlined dispatches can use different visitors within one caller.

The replay looks for direct E8 and E9 edges to these methods in other unwind ranges. It filters possible sites by displacement, then requires the caller's instruction stream decoded from its start by Capstone to contain the corresponding call or jump. Decoding establishes a static instruction reference. Reachability of every branch and concrete application type remain open. The replay keeps the last site to each callee in a caller, splits groups at repeated newtype dispatches, and requires two distinct method names. A fixed method order in [rebuild.py](rebuild.py) reserves an anchor per group. All 4,810 anchors are excluded globally. When callers overlap, the largest group wins, with lower caller VA breaking ties. The resulting choice of 21,195 predictions uses call sites, method shapes and addresses. No failed prediction gets a second choice. Another 2,179 functions have no selected prediction.

Only the reserved anchors supply linked visitor operands. The harness object sections independently supply the instruction bytes, relocation offsets, types and addends. Each sibling receives fresh signed displacements calculated as destination plus addend minus field VA. The full rebuild checks all 768 source symbols, bytes, relocation triples and operand roles against the saved Rust objects. The input archive is [serde_core 1.0.229](https://static.crates.io/crates/serde_core/serde_core-1.0.229.crate) with SHA-256 `67dca2c9c51e58a4791a4b1ed58308b39c64224d349a935ab5039aa360942a48` under its [MIT license option](SERDE-LICENSE-MIT).

| Source field | Evidence for the destination |
| --- | --- |
| PC32 expected-value vtable | Anchor's .data.rel.ro object, relative relocation at +24, formatter FDE and expected string |
| GOTPCREL Unexpected formatter | Unique .got slot 0x64dfed0 relocated to the independently compared formatter at 0x5c4f380 |
| PC32 Display for a reference | Anchor's 16-byte thunk loads the data and vtable pointers and dispatches through slot +24 |
| PC32 formatted message | Unique compressed invalid-type template at 0x44f07a |
| PLT32 error constructor | One of six independently compared rmp-serde Error::custom bodies |

## Raw results and controls

[Every prediction](predictions.tsv) records the target, caller, anchor, both instruction sites, [source-derived archive](placed.bin) offset, length and mismatch count. The archive contains the 143 failed predictions too. Those span 16,319 bytes with 287 unequal positions, all in the first PC32 field. Shared control flow alone underdetermines which vtable to select. The registry retains their original candidates. Each of the 21,052 successes compares the entire body without masks. Rebinding each destination individually eight bytes away breaks that comparison in all 105,260 trials. [Offline counts and output digest](summary.json)

The caller grouping rule was developed on this image. This is a within-image placement reconstruction using disjoint references. It does not recover the original application type graph or prove a whole linked build. Earlier census records retain the unplaced objects, relocation evidence, and candidate attribution.

## Replay

Run from the repository root with Python 3, Capstone 5.0.7, GNU objdump 2.47 and Rust 1.95.0. The fast replay uses the archived objects. The full replay also builds the three parent harnesses from their locked offline dependencies using ThinLTO and checks the original ELF sections. Both compare the regenerated results with all three retained outputs.

```sh
p=research/work-items/RE-002-node115-serde-visitor-link
python3 -B "$p/rebuild.py"
python3 -B "$p/rebuild.py" --build-dir work/visitors-build
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
