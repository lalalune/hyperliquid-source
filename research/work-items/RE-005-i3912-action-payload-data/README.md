# RE-005 · #3912 · Action serializer data and the owned fee-trial writer

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses use the ELF virtual address space. Offsets start at the function's FDE.

## Evidence

- Change types: non-ui
- Test results: [Offline output](validation.txt) on `f307a2aa4de630393eff25223b4ce2e0432c3f46` with this change. Two fresh Rust objects agree. Seven string lengths, the 87 focused Python checks, 102 action-wire tests, eight alternate serializer tests, Clippy, inventory reproduction and catalogue checks passed. The earlier repository-wide run had failures outside this focused run.
- Proof of change: [Compiler export](trial.json), [field decisions](operands.tsv), [placed sections](placed.hex) and [full comparisons](comparison.json). 45 of the 327 changed functions match without masks across 26,414 bytes. All 327 retain their previous candidates. The window count stays unchanged.
- Runtime logs: [Commands, compiler diagnostics and tests](validation.txt). Only independent code ran. The target was read as data. Checkout prefixes were removed.

## What recovered the missing 814 bytes?

The [alternate serializer builds](../RE-010-alt-action-serializers/README.md)
lost the comparison at `0x36ab130` after the token wrapper correction.
The previously linked Action dispatcher at `0x36b3f80` still calls
`0x36ab130..0x36ab45e` for arm 55, canonical tag `0xbd`. It emits a
five-entry map in named mode. Two keys are 15 bytes each, written with
overlapping immediate stores. The first 17-byte key uses a 16-byte load
at operand +309 followed by a one-byte store. The final 17-byte key
uses a string writer with its address at +476. The four values come
from pointer/length pairs at +8/+16, +32/+40, +56/+64 and +80/+88.

[trial.rs](trial.rs) projects twelve variants to keep the tagged
serializer shared. A local non-inlined implementation writes the four
fields of the **current** owned payload, using the live Text type.
The test compares the projected writer and full enum with explicit
MessagePack bytes at lengths 0, 31, 32, 255, 256, 65535 and 65536.
The UTF-8 control occupies two bytes. The wider vector keeps the
allocation layout arguments in the shared reserve path.

An exploratory derive-only build produced the 817-byte form with an
extra return-register move. Three codegen units with the local writer
produce the 814-byte section. The unit count, module layout and
inlining choice describe this reconstruction. The original build
configuration remains unknown. The two fresh builds agree on the
unlinked section, all 16 relocation fields and their referents.
[The earlier record](../RE-005-node115-reuse-callee-audit/snapshot/first-serializer-record.json)
checks the new result after extraction. Its withdrawn bytes are never
used to build this window. The separate generic at `0x520cef0` remains open.

During integration, [the heavy-13 layout](../RE-005-i3912-alt-serializers-layouts/README.md)
independently restored this window in `0a1e7a6265`. Its masked section,
literals and 16 compiler relocation records agree with this build.
Keep the existing window ID and heavy-13 evidence as the prior candidate.
Register only the improvement from 764 to 814 raw-equal bytes here.
The earlier local run predates that registration. The integration checks
in [the log](validation.txt) compare both records and reject double counting.

The two addresses `0x79cff4` and `0x79d014` follow from the ordered
key run below. The [prior peer rule](../RE-005-i3912-action-payload-links/README.md)
excludes the fee-trial payload type and identical compiler bodies.
Seven independent symbol/body pairs predict `0x41c6610` for seven
string calls, eight predict `0x43bd910` for seven reserve calls.
Both are exact FDE starts. These placements bring agreement from
764 to 814 bytes with no remaining masks.

## How the other data references were predicted

[payload_data.py](payload_data.py) keeps the earlier 475-payload
population. Of 328 previously registered sections, 326 improve and
two stay untouched. Another 147 serve as controls. The new trial
section cannot witness any of these placements.

The [dispatcher tables](../RE-005-i3912-action-dispatch-data/README.md)
assign each parent to one of three string pools. The first four rows
below use compiler records and the target's read-only data. The remaining
rows use withheld-function comparisons within a pool.

| Rule | New fields in the 326 prior windows | Required evidence |
| --- | ---: | --- |
| Aligned constants | 638 | Unique shortest span for all aligned literals of a width, including dispatcher names. Widths are 4, 8, 16 and 32. |
| Four fee-trial keys | 16 | Each pool contains two complete ordered runs. Exclude the one followed by the Serde diagnostic `struct StartFeeTrialAction with 4 elements`. |
| Unique occurrence | 54 | A literal at least three bytes long occurs once in its pool. Count overlapping matches. |
| Relative switch | 30 | Every compiler case offset agrees at exactly one aligned table, including repeated cases. |
| Same payload | 1,324 | A different serializer of this Rust type refers to the same literal. Exclude all copies of the tested section hash and require unanimous agreement. |
| Chain names | 60 | Other payloads agree and the entire ordered chain-name run matches. |
| Unreachable diagnostic | 68 | Other payloads agree on the exact shared panic string. |

The last two rules require at least four distinct other symbols and
four other body hashes. Applying this rule to arbitrary keys produced
473 correct and **seven wrong** predictions for `usd`, `nonce` and
`destination`. The comparison retains all seven. Ordinary field names
can repeat across modules within one pool.

The sibling rule can use a single other serializer. Two serializers
can corroborate one another, so these are conditional predictions
given the existing compiler matches and the other functions in this
ELF. They do not establish independent recovery of the linker layout.
Each accepted displacement is computed as destination minus the address
after its four-byte field. The replay checks all fixed bytes and all
identified literals and switches against the complete target FDE.

Across the 327 updated windows, placing 2,206 fields raises raw agreement
from 207,916 to 216,690 of 223,497 bytes. The starting count includes
the newly compiled fee-trial section. Tests perturb every new field,
restore the unplaced inputs, remove the complete body class from peer
selection, corrupt and duplicate switches and inject conflicting peers.
The 282 incomplete windows retain 338 PC32, 1,495 PLT32 and 17 GOTPCREL
masks. The two unchanged sections retain eight further masks. Nested
data objects, callees, other Action paths, full-component boundaries
and whole-image identity remain separate questions. No gate changes.

## Replay from the repository root

Use an unused output directory. The Rust harness uses the alternate
serializer lockfile. The Python checks use the repository tools and
pyelftools 0.33.

```sh
export PYTHONDONTWRITEBYTECODE=1 CARGO_NET_OFFLINE=true
d=$(uv run --offline --with pyelftools==0.33 python -B -c 'import elftools,pathlib;print(pathlib.Path(elftools.__file__).parents[1])')
export PYTHONPATH="$PWD/tools:$d"
p=research/work-items/RE-005-i3912-action-payload-data
bash "$p/build.sh" work/action-wire-115/payload-data
python3 -B "$p/payload_data.py" --objects work/action-wire-115/payload-data
python3 -B -m unittest -v tests/test_action_wire_payload_data_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Omit `--objects` to replay the saved compiler export without rebuilding.

## Integration on bb53a6b339

The first attempt to register the new arm collided with the other
contributor's identical extent. Preserving that record as a prior
candidate exposed a second issue. The layout replay classified its own
`0x36ab130` as occupied by unrelated work because it only inspected the
active source path. That excluded this function from a fresh selection.
The layout reader now follows the prior candidate and requires the same
ID, component, target, start, end and target hash. Its check rejects a
changed extent. This restores the selection without modifying compiler
evidence or adding a second window. The integration run checks the saved
layout objects. It does not recompile the seven alternate layouts.
