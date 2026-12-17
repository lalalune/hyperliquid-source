# RE-001 #3906 Direct and tracked file values

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `85ba1dc82` with the [MIT selector](../../../src/node115-base/src/file_value.rs).
What does the caller of the [earlier conditional edge](../RE-001-node115-loc-edge-565c3cb/)
return after reporting a failed load?

## Observations

The complete ELF FDE spans `0x565c340..0x565c3ee`. A nonzero byte at
input offset zero returns the pointer at +8 unchanged. With a zero tag,
the function adds eight to that pointer for its result. A zero word at
pointer +128 skips reporting. Otherwise the function formats a reference
to that word using the message at `0x443c67`. It saves the result in
rbx across the call through `0x64e0b18` to `0x150b310`, then returns it.
The Location at `0x64b0c18` resolves to `base/src/file_mod_time_tracker.rs:62:13`.

The two formatters at `0x4e395b0` and `0x582a220` match the rebuilt
anyhow error reference and the existing 10,000-byte LimitedDisplay.
Their call and data destinations are checked in [verify.py](verify.py).
Both functions have prior registry entries. Only the selector is new.

## Interpretation and limits

A borrowed enum with direct and cached arms reproduces the observed
selection and leaves the previous error intact. The [probe](probe.rs)
projects opaque fields onto the two observed offsets. The actual cached
type, its extent, and the meaning of the first word remain unknown.
The [reporting boundary](report.rs) models an absent pointer and six
zero bytes. The field types are hypotheses. No logger implementation,
writer vtable closure, unwind placement or runtime execution is claimed.
The source Location is probe.rs:21:13. Identity remains open.

The initial variant computed the value address after reporting and used
an array of six bytes. It produced 177 bytes. A cold reporter produced
171. Binding the value before the callback and passing six individual
bytes to an ordinary reporter gives 174 bytes, 153 raw equal and 150/150
equal outside five PC32 and one GOTPCREL field. Each field is four bytes
with addend -4 from ET_REL. [Raw records](records.json) include both
formatter controls and [compiler bytes](rebuilt.hex) in that order after
the selector. The check rejects mutations inside relocated fields using
the observed linked destinations. This is a normalized comparison.

## Replay

From the repository root with Python 3.12.3, rustc 1.95.0
(59807616e 2026-04-14) and the calendar replay dependencies cached,
run the following static comparisons and local tests.

```sh
p=research/work-items/RE-001-node115-foundation-file-value
bash "$p/replay.sh"
python3 -B -m unittest -v tests.test_foundation_file_value_115
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline output](offline.log) covers the ThinLTO comparison, direct
bypass and repeated failure tests, single-bit changes in every code
byte, data mutations, and incorrect relocations and extent. The probe
uses edition 2021, optimization level 3, checked overflow, vendored
anyhow 1.0.86 and tikv-jemallocator 0.6.0. No captured program or
comparison library runs. Recover the concrete cache layout from the
constructor before assigning additional field types.
