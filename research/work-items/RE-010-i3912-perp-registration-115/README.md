# RE-010 #3912 · Perpetual asset registration

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 73a80c379a0. Static analysis, interpreted #115 instructions and
offline Rust builds. No execution of the captured program.

## Which record is behind each selector?

In [1,444 signed action body comparisons](forms.tsv) the first selector
of perpDeploy reaches 0x39f5470 and 0x4691970. The second reaches
0x3a22ee0 and 0x4692410. [forms.py](forms.py) checks these paths through
the MessagePack reader with text, binary and ordinal selectors. Outer
key ordinals 0 and 1 are registerAsset and registerAsset2. The payloads
carry maxGas, assetRequest, dex and schema. Both nested requests require
coin, szDecimals, oraclePx and marginTableId.

| Variant | Fifth required field | Accepted | Error 0xc0 |
| --- | --- | ---: | ---: |
| registerAsset | onlyIsolated, a boolean | 386 | 301 |
| registerAsset2 | marginMode, an enum | 419 | 338 |

All 120 permutations of each request map work. The nested requests
reject unknown fields. The enclosing payload and schema skip them.
Maps can omit maxGas, schema, oracleUpdater and isStar. The first three
default to nil, the last to false. A schema array has three or four
positions. A parent array needs four. The enum accepts a string or
a one-entry map with nil or an empty map as the unit value. A bare
ordinal fails. Both output forms emit the mode's text.

[The signed body reader](../../../src/action-wire/src/user/body.rs)
normalizes both actions to the reconstructed PerpDeploy records.
[The Rust test](../../../src/action-wire/tests/written_bodies_115.rs)
compares acceptance, the selector-prefixed encoding and the named
encoding. Inputs also vary integer widths, addresses, duplicate and
missing fields, invalid names and array lengths. The interpreter uses
the [written-body harness](../RE-010-i3912-written-action-bodies/).
These cases exercise no signatures, consensus rules or trading state.

## Ownership and code comparison

The [type review](../RE-001-node115-ownership-rules/types.tsv) puts both
types in action-wire with probable confidence. The first rests on the
two-sided writer order in two units. The second is held by Hip3DeployAction
and VoteGlobalAction. [The 53 moves](../RE-001-node115-ownership-rules/effects.tsv)
use R1. The field tables identify the fifth key even where the proposed
label listed only four. At 0x28dd9a0 and 0x53a6d70, calls to 0x293ba20
and 0x5432df0 respectively pass marginMode. This corrects the type to
RegisterAssetRequest2. The two other split writers call 0x293b620
and 0x5432f00. The historical type table and proposals remain intact.
The inventory uses address-specific anchors. Shared MarginMode helpers
are outside these moves.

[verify.py](verify.py) replays 43 placed bodies (51,290 bytes, 1,026
fields) against the original unlinked records. These include 20 field
visitors, six expectation formatters, eight readers and nine writers.
The other ten readers were vendored-crates windows. The locked operations
and requests probes give 57,856 bytes, 53,129 equal before placement,
52,568 outside the 1,322 four-byte relocation fields. The same unlinked
hashes and compiler addends are required as in the earlier censuses.
PC-relative placement uses the #115 operand destinations. All bodies
agree without masks. The verifier changes each addend independently
for the ten readers and flips one bit per field in the other 43.

The ten readers have 40 table references with 300 slots. Seven jump
sequences load the high bit into r12 between the addition and the jump
through rax. The comparison covers byte and object references, 86 nested
slices and 101 method references. The ten compiler unwind records and all
53 merged unwind comparisons agree. Of 873 function operands, 685 agree
on fixed bytes and unwind, 168 differ in extent and 20 reach the unwind
PLT. The helper, whole-ELF and source ownership questions remain open.
No gate changes.

## Reproduction

From the repository root with Python, Capstone and Rust 1.95.0
(59807616e, LLVM 22.1.2). [build.sh](build.sh) uses the locked release
profiles and the vendored serde source path remap. Choose a fresh build
directory. Omitting the directory from the verifier replays the saved
compiler records. [target.log](target.log) records the results and
[offline.log](offline.log) records the 130 action-wire tests.

```sh
p=research/work-items/RE-010-i3912-perp-registration-115
bash "$p/build.sh" work/registration3912
python3 -B "$p/verify.py" work/registration3912
python3 -B "$p/forms.py"
cargo +1.95.0 test --manifest-path src/action-wire/Cargo.toml --locked --offline -j2
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
```
