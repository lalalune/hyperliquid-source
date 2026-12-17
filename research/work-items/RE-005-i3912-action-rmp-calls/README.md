# RE-005 · #3912 · MessagePack callbacks from the inline-maps build

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [previous search](../RE-005-i3912-action-dispatch-calls/README.md)
required literal evidence for first-party children. Can independently
compiled bodies and encoder calls identify children that lack field
names? This question concerns the 196 outstanding MessagePack call sites
from the [enum study](../RE-005-i3912-action-enum-calls/README.md).

## Evidence

- Change types: non-ui
- Test results: [Linux x86-64 offline output](validation.txt), base `1adeb7f9141e8f00ffc700769619bc631a1c700f` with this packet and retained-entry replay changes. Both Rust builds produced identical projected sections and references. The 51 focused Python tests, 98 action-wire Rust tests, eight alternate serializer tests and action-wire Clippy passed. Both inventories reproduced.
- Proof of change: [Six FDE comparisons](comparison.json), [all 196 decisions](operands.tsv) and [placed bytes](placed.hex). 45 additional PLT32 fields raise raw equality from 63,010 to 63,161 of 63,696 bytes. All six agree outside the remaining 151 call operands. None are completely raw-equal. The five fully matched JSON dispatchers are unchanged.
- Runtime logs: [Offline builds, initial replay failures, comparison and controls](validation.txt). Only independent code ran. Captured artifacts were read as data. The checkout prefix and the temporary build symlink prefix are removed from paths.

## Compiler evidence

[rmp_calls.py](rmp_calls.py) uses the existing
[alternate serde harness](../RE-010-alt-action-serializers/harness/Cargo.toml)
and its pinned offline build recipe. The two cargo target directories
started empty. Both used Rust 1.95.0, x86_64-unknown-linux-gnu, the
inline-maps feature, 16 codegen units and saved temporary objects. One
build was collected before filtering and projected from those records.
The second was projected directly from the build. Warnings from vendored
dependencies are retained.

The [Rust archive](objects.bin) holds unlinked section bytes. Its
[index](objects.json) lists the shortened symbol, object identifier,
length and ordered relocation/reference pairs. Strip the compiler hash
suffix as the existing archive does. Keep Action child symbols with at
least 128 fixed bytes and four-byte fields of types 2, 4 or 9 with addend
-4. Exclude a leading table reference because the preceding work found
untagged nested-enum counterexamples.

Indexing by symbol and body alone gave 890 pairs. Some identical code
references different symbols or literals. Hash the body together with the
ordered reference list and its fields, encoded as compact JSON with sorted
object keys. This retains 908 distinct templates. Only the rebuilt
projection is archived. No target instructions enter the compiler input.

## Prediction and limits

1. Fill all eleven dispatcher bodies with 00 in a private image. Repeat
   independently with FF. Require both outputs to agree. Use the
   established caller search to identify the six string writers before
   considering the new templates.
2. Search disjoint FDEs of the same length, comparing every fixed byte,
   literal and internal table. The new templates yield 519 symbol/FDE
   matches. Pool these with all earlier matches. The new build alone
   would select the Cancel arm at `0x36b3f80`. The combined evidence
   leaves both candidates in the log.
3. Require a single address for the arm symbol in its serializer family.
   All 45 selected children have a compiler call to write_str whose
   displacement reaches the expected writer. 34 have no literal
   references. Their placement depends on compiled shape, symbol and
   family. This is an inference specific to the available builds.
4. Nine of the 45 share an address with another arm. A separate
   singleton prediction for that arm and its earlier unmasked call
   must agree. For example, arms 48 and 40 at `0x2bce570` both reach
   `0x24125a0`. These aliases do not establish new functions.
5. Only after prediction, apply each new displacement and compare the
   full FDE. The [tests](../../../tests/test_action_wire_rmp_calls_115.py)
   corrupt each child, shift each destination by eight bytes, alter
   compiler references and restore every prior dispatcher digest.

The remaining 138 sites without a candidate and 13 ambiguous sites
keep their original masks. No new coverage, child ownership, component
denominator or identity gate is claimed.

The log records five registration blockers. The original dispatcher
and Wave 1 checks compared the latest links with older inputs. Three
preceding tests also assumed their own archive was current. Their
named predecessor checks now include this successor. Earlier compiler
archives, original logs and comparisons remain unchanged.

## Reproduction

From the repository root with NumPy, Capstone and the cached dependencies:

```sh
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2 PYTHONDONTWRITEBYTECODE=1
libs=$(uv run --offline --with pyelftools==0.33 python -B -c 'import elftools,pathlib; print(pathlib.Path(elftools.__file__).parents[1])')
export PYTHONPATH="$PWD/tools:$libs"
c=research/work-items/RE-005-i3912-action-rmp-calls
a=research/work-items/RE-005-node115-action-serialize-dispatch
out="$PWD/work/aw16/next115/dispatch-link/serde"
make doctor
make reproduce
python3 -B research/work-items/RE-010-alt-action-serializers/rebuild.py
bash "$a/build.sh" "$out"
python3 -B "$a/verify.py" --build-dir "$out"
python3 -O -B research/work-items/RE-010-i3912-action-wire-relocations-wave1/rebuild.py --double-build --stage
python3 -B "$c/rmp_calls.py" --build "$(mktemp -d "$PWD/work/rmp16.XXXXXXXX")"
python3 -B "$c/rmp_calls.py" --build "$(mktemp -d "$PWD/work/rmp16.XXXXXXXX")"
python3 -B -m unittest -v tests/test_action_wire_rmp_calls_115.py tests/test_action_wire_enum_calls_115.py tests/test_action_wire_dispatch_calls_115.py tests/test_action_wire_dispatch_data_115.py tests/test_action_wire_action_serialize_dispatch_115.py tests/test_action_wire_i3912_relocations_wave1_115.py tests/test_action_wire_i3912_serializer_2bcbbf0_115.py tests/test_alt_action_serializers_115.py tests/test_action_wire_reuse_callee_audit_115.py tests/test_action_wire_multisig_rmp_link_115.py tests/test_action_wire_multisig_outer_writers_115.py
cargo +1.95.0 test --offline --locked --manifest-path src/action-wire/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/node115-alt-trading-action-serialize/Cargo.toml
cargo +1.95.0 clippy --offline --locked --manifest-path src/action-wire/Cargo.toml --all-targets -- -D warnings
(cd "$c" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```
