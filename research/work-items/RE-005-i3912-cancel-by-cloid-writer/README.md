# RE-005 · #3912 · Separating two identical cancellation payload writers

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis on source revision `f03b751d6ab7f30685b2e55f98153a6ea231a39e`.
The captured node was read only.

## Why the payload body cannot identify the type

The [tag arms](../RE-010-action-serialize-tag-dispatch-115/arms.tsv) and
[collection key analysis](../RE-005-i3912-action-rmp-fields/README.md)
already distinguish the cancellations. This check follows the original
compiler symbol references that are lost when shortening the generic writer
name in the [alternate serializer record](../RE-010-alt-action-serializers/comparison.json).

In each of two clean four-codegen-unit builds, the 533-byte `CancelAction`
and `CancelByCloidAction` symbols are **identical**, including all nine
relocation field positions, types and addends. They agree with 499/533 raw
bytes of the FDE starting at `0x46c9950` and all 497 bytes outside the fields.
Both reference `UnvalidatedCollection`. Eight referents agree even before
shortening the names. Only the PLT32 field at decimal +176 selects a different
full `serialize_newtype_struct` symbol. Its destination separates the types.

| Source collection selected by +176 | Node collection | Raw equal / 935 | Outside fields / 879 |
| --- | --- | ---: | ---: |
| CancelByCloid | 0x419faa0 | 885 | 879 |
| CancelByCloid | 0x41a4110 | 687 | 685 |
| Cancel | 0x41a4110 | 881 | 879 |
| Cancel | 0x419faa0 | 690 | 685 |

Both builds give these results. Each comparison uses only the source
object's four-byte RELA fields at their recorded offsets. The payload has
eight PLT32 and one PC32. The collection has seven PLT32, two PC32 and
five GOTPCREL. All addends are -4. No relaxed bytes are excluded.
Crossing the same-size writers leaves 194 differences each way, beginning
at +73 in the calculation of the byte span for the vector.

## Independent check from the node

[check.py](check.py) checks ten whole FDE extents in `.text` and follows
the signed jump table at `0x79a0cc` in `0x36b3f80`. The arms supply both
the variant and its wire spelling.

* Slot 4, `CancelByCloid` / `cancelByCloid`, calls `0x46c9950`. Its E8 at
  `0x46c99ff` calls `0x419faa0`. All four item calls reach `0x46c9d50`,
  with a 20-byte element stride. Named output uses `asset` (dword at +16)
  then `cloid` (16 bytes at +0).
* The item call at `0x46c9e64` passes 34 bytes of scratch, length 16 and a
  cleared r8d. The single `.rela.dyn` RELATIVE entry for slot `0x64e4d08`
  resolves to `0x2eabb50`. It writes `0x`, keeps the first high nibble
  even when zero and emits two lowercase digits per byte. The returned
  pointer and length reach `0x41c6610` at `0x46c9e70`. Length 34 selects
  the successful str8 path with bytes `d9 22`.
* Slot 3, `Cancel` / `cancel`, calls the **548-byte** `0x3c25890` and
  then `0x41a4110`. Its item calls reach `0x3c24bf0`, stride 16.
  The keys are `a` (dword at +8) and `o` (qword at +0), both using
  the integer writer at `0x3d51450`.

This supports the existing `CancelByCloidAction` identification at
`0x46c9950`. The compiled 533-byte `CancelAction` is a false positive there.
Each source collection calls two distinct item symbols of the expected
element type, while each node collection calls a single VA. Neither tested
layout reproduces those full item bodies. The cloid candidates are 514 and
305 bytes vs 536, and the sibling candidates 453 and 276 vs 462.
The two builds establish this collision only. They do not establish the
original Rust names, every helper or error path, a linked placement or
whole-node equivalence. No registrations or credit change.

## Offline reproduction

From the repository root, first verify this packet and replay the native
checks. Each of 29 single-byte corruptions is applied to an in-memory read
after authenticating the node, so the path checks must catch it.

```sh
N=research/work-items/RE-005-i3912-cancel-by-cloid-writer
P=research/work-items/RE-010-alt-action-serializers
(cd "$N" && sha256sum -c MANIFEST.sha256)
python3 -B "$N/check.py"
```

For the full comparison, use the existing harness on the recorded source
revision with cached locked dependencies. Its build helper uses Cargo
+1.95.0, release, `--locked --offline`, `x86_64-unknown-linux-gnu`,
`-C save-temps`, and a fixed source path. Supply fresh target directories.

```sh
out=$(mktemp -d)
CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 PYTHONPATH="$PWD/$P" python3 -B - "$out" <<'PY'
from pathlib import Path
import sys
import rebuild as r
r.FIXED.symlink_to(r.ROOT)
try:
    for feature in ("inline-maps", "separate-unit"):
        r.build(Path(sys.argv[1]) / ("units-4-" + feature), feature, 4)
finally:
    r.FIXED.unlink()
PY
python3 -B "$N/check.py" "$out/units-4-inline-maps" "$out/units-4-separate-unit"
python3 -B tests/test_alt_action_serializers_115.py -v
cargo +1.95.0 test --offline --locked --manifest-path src/node115-alt-trading-action-serialize/Cargo.toml
```

[Offline output](offline.log) includes the compiler and source pins,
full object symbols and hashes, target ranges, raw and unmasked difference
offsets, negative controls, and the focused Python and Rust test results.

## Evidence

- Change types: non-ui
- Test results: [New run](binding.log) on `a8951b7625ba6c5976a5f102ab383c0ffb22c8b7` plus this change. Both four-unit builds distinguish the two calls. The tests reject exchanged collections, changed types, duplicated layouts and a changed masked operand.
- Proof of change: [Compiler symbols and comparisons](binding.json), [unmodified section](payload.hex), [branch and object checks](check.py) and [registration tests](../../../tests/test_action_wire_cancel_binding_115.py).
- Runtime logs: [Offline build and target replay](binding.log). The captured node was only read. The previous observations and failures in [the earlier run](offline.log) remain available.

### Restoring the cancellation attribution

The newer RE-010 record after `442b0aef64` identified `0x46c9950` as
`CancelAction`. Its recorded generic symbol drops the suffix that distinguishes
the collection writers. Following the full names in both new objects
again identifies the cloid collection. A match on the outer payload alone
cannot resolve this collision. The registration now uses the
`CancelByCloidAction` object with its full +176 destination and preserves
the superseded candidate. Its 499/533 raw and 497/497 fixed-byte counts
are unchanged. Neither the separate 548-byte `Cancel` payload nor the
935-byte callees receive any additional credit. Complete item rebuilds
and full-component identity remain open.

The current-source replay needs only the wide binary of the existing
harness. Run the following commands from the repository root with fresh
target directories to regenerate the two registration files.

```sh
N=research/work-items/RE-005-i3912-cancel-by-cloid-writer
P=research/work-items/RE-010-alt-action-serializers
out=work/cancel-115
for feature in inline-maps separate-unit; do
    CARGO_TARGET_DIR="$out/units-4-$feature" CARGO_BUILD_JOBS=2 \
        CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 RUSTFLAGS="-C save-temps" \
        cargo +1.95.0 build --release --offline --locked --manifest-path "$P/harness/Cargo.toml" \
        --features "$feature" --bin wide --target x86_64-unknown-linux-gnu
done
python3 -B "$N/check.py" --bind "$out/units-4-inline-maps" "$out/units-4-separate-unit"
python3 -B -m unittest -v tests/test_action_wire_cancel_binding_115.py
(cd "$N" && sha256sum -c MANIFEST.sha256)
```
