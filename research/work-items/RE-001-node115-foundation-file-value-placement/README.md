# RE-001 #3906 | File value selector placement

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `ac063e196`. Can another caller place the six references of the
[direct or tracked selector](../RE-001-node115-foundation-file-value/)?

The [IP rate path](../RE-012-node115-rate-config/) has an independent
FDE at `0x59db3a0..0x59db6f4`. Its error test at `0x59db573` skips the
report on null. Both paths reach the multiply at `0x59db5fb`. The five
RIP-relative LEAs and one indirect call between them supply the two
Display functions, message, outer template, Location and reporting slot.
The [six bindings](records.json) include the specific instruction addresses.
Both formatter hashes and extents are checked against the previously
compared callbacks. The Location resolves to
`base/src/file_mod_time_tracker.rs:62:13` and the slot to `0x150b310`.

[Placement](verify.py) uses the parent compiler bytes, field positions,
kinds and signed addends. Each zero field receives the destination from
the other caller plus the addend minus the field VA. All 174 bytes of
`0x565c340..0x565c3ee` agree after placement, up from 153. No mask remains.
The [tests](../../../tests/test_foundation_file_value_placement_115.py)
erase the selector before placement and separately change the peer
instructions, displacements, compiler fields and extent. The original
normalized comparison stays available. No caller or formatter is added.

Both callers use the same limited Display. The [cached read](../../../src/node115-base/src/file_mod_time_tracker.rs)
now uses that adapter even when no direct alternative is present. The
test crosses the 10,000-byte limit with a two-byte character and checks
two reports with the original value retained. Application payload types,
logger semantics, unwind placement and whole-component identity remain open.
This recovers code under the observed layout. The Location is bound from
the other caller, while the probe still emits its own filename and line.

## Offline replay

The parent script recompiles with rustc 1.95.0, edition 2021, optimization
level 3, ThinLTO, checked overflow and tikv-jemallocator 0.6.0. Only
rebuilt tests run. From the repository root, reproduce [these checks](offline.log).

```sh
p=research/work-items/RE-001-node115-foundation-file-value
bash "$p/replay.sh"
python3 -B "$p-placement/verify.py"
python3 -B -m unittest -v tests.test_foundation_file_value_placement_115 tests.test_foundation_file_value_115
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml
(cd "$p-placement" && sha256sum -c MANIFEST.sha256)
```
