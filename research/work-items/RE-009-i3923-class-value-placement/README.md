# ABCI class-value placement (#3923)

The two class-value functions in Linux node #115 have different exchange
layouts. The original Rust objects and their independent builds are in
[RE-009-node115-class-value](../RE-009-node115-class-value/). This packet
retains both objects in the registry as prior candidates and places their
relocations without changing the other bytes.

| Start | Size | Before | After | Gain |
| --- | ---: | ---: | ---: | ---: |
| 0x5575680 | 2,269 | 2,042 | 2,269 | 227 |
| 0x5575f60 | 2,269 | 2,045 | 2,269 | 224 |

## Prediction

The raw objects differ in 15 memory displacements and two immediate
operands. In every case the second value is larger by 0xb70. All 68
field positions, relocation types, addends and symbol roles agree after
removing Rust symbol hashes, anonymous object hashes and ThinLTO suffixes.

For each direction the predictor receives the unlinked object, the
other function's linked bytes and the read-only data section. It has no
argument for its own linked body. Each of 67 peer fields recovers S
from the signed displacement and the peer field address. The linker
writes S + A − P at the new location. For a GOT operand S is the slot.
All four references to DEFAULT must resolve to the same symbol including
the two with addend 116 instead of −4.

The PC32 field at +30 needs its own jump table. Scan the aligned words
in .rodata and require a unique base where all five signed offsets lead
to the compiled branch offsets in order. Each function is checked only
after its own prediction. The bidirectional test uses two observations
from one capture. It is target-assisted placement, not an independent
whole-node link. It gives no new function, callee equivalence, runtime
or gate claim.

## Replay

From the repository root with the pinned node, Python test dependencies
and Rust 1.95.0 on Linux x86-64, run

```sh
python3 -B research/work-items/RE-009-node115-class-value/verify.py --rebuild --controls
python3 -B research/work-items/RE-009-i3923-class-value-placement/verify.py
python3 -B tools/run_tests.py tests --only tests/test_abci_class_value_placement_115.py
```

The verifier reads the capture as data. Neither the node nor the
class-value probe needs to run.

## Apply-block records in the same shard

The previous candidate file in RE-009-i3923-apply-block-pair-115
contained five extent mismatches. Two have since been superseded by
the current apply-block bodies, which retain the older records under
prior_candidate. The catchup layout and both collectors remain
extent mismatches. Restoring those three rows gives them no byte credit.

## Timed and untimed block application

The unlinked objects from RE-009-node115-apply-block have 110 and 116
four-byte fields. Comparing exact compiler symbols, relocation kinds
and addends gives 104 common fields in each direction. For each one,
recover the address S from the other layout and emit S + A − P. Repeated
occurrences in a peer must agree. GOT references use the slot address.

The five layout-specific calls to begin, execute actions, end, commit
and save a mismatch report use the previously recorded PAIRS map from
RE-009-i3923-apply-block-pair-115. The same packet's FIXED map supplies
the two reply collectors and four timing calls. The two timed cleanup
calls use registered core windows at 0x5a4f110 and 0x5a3d400. Their
roles are inferred. The latter is a layout-equivalent representative.
These 18 fields are target-assisted bindings, not independent predictions.
The 208 common fields use the peer only. None of these assignments
establishes equivalence of the callees or an independent executable.

| Start | Size | Before | After | Gain |
| --- | ---: | ---: | ---: | ---: |
| 0x5a04e40 | 6,072 | 5,707 | 6,072 | 365 |
| 0x5a06600 | 6,326 | 5,944 | 6,326 | 382 |

Each active row retains the unlinked compiler body under prior_candidate,
and the older extent mismatch one level deeper. The verification below
uses the stored objects. Rebuilding those objects separately requires
the original harness's pinned Cargo dependencies.

```sh
python3 -B research/work-items/RE-009-node115-apply-block/verify.py --controls
python3 -B research/work-items/RE-009-i3923-class-value-placement/block_link.py
python3 -B tools/run_tests.py tests --only tests/test_abci_block_placement_115.py
```

## Rebuild the block objects before placement

With the original lockfile dependencies in the local Cargo cache, run
`python3 -B research/work-items/RE-009-i3923-class-value-placement/rebuild_blocks.py`
from the repository root. The verifier uses the original offline build
routine in RE-009-node115-apply-block. It selects exactly one function
per size by symbol and length, before looking at the node.

For a Linux cache missing chrono 0.4.38 and the Android time-zone
index entry, add `--vendored-chrono`. This path uses a fresh temporary
workspace and the repository source in src/node115-base/vendor/chrono-0.4.38.
Only in that copy it removes the Android-only dependency and feature
reference and points Cargo at the local chrono package. It checks the
resolved package versions, sources and checksums against the original
lockfile, allowing only the local chrono source and absence of
android-tzdata 0.1.1. The other Linux dependencies and registry metadata
must already be cached. The repository manifests and lockfile stay intact.

Two clean Linux x86-64 runs of the vendored build reproduced the 6,072
and 6,326 unlinked bytes, call-frame instructions, augmentation and
208- and 232-byte exception tables. Build-specific symbol hashes varied.
The check requires consistent one-to-one renaming across both objects,
identical field positions, kinds and addends, and matching referenced
constants. It then uses the fresh symbol names in the peer comparison.
The resulting 12,398 bytes match after target-assisted placement.
