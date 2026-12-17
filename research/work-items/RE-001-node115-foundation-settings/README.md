# RE-001 | Optional monitor settings

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` with integrated changes.
Static analysis and offline Rust tests. New code is MIT. Published crates
retain their upstream terms. No captured execution or personal data.

## Missing and failed reads

The [disk check](../RE-001-node115-foundation-disk/README.md) and
[sandbox routes](../RE-001-node115-foundation-api-url/README.md) share
the cell at `0x64f0210`. Its initializer `0x1568b20` forces the config
at `0x64f06c0`, formats the directory at +24 with the suffix from
`0x43058f` and calls `0x15016f0`. Both locations name
`base/src/api_secrets.rs` line 37, columns 5 and 31.

The [reader](../../../src/node115-base/src/settings.rs) follows the
regular-file predicate at `0x150170f` **before** home expansion. A false
result returns tag 2, which selects defaults. Otherwise the reader expands
the path, checks again and dispatches on the extension. The fixed suffix
selects text. Failures after the initial check return tag 3, which reaches
Result::unwrap_failed. The tests use an isolated synthetic file and an
injected decoder. They exercise a missing path, directory, valid content
with whitespace, rejected content and invalid UTF-8. The first missing
path test would panic if it tried to resolve the home directory.

## Layout and comparison

Default stores and cleanup at `0x158afa0` constrain a 448-byte payload.
The [layout fixture](driver.rs) reproduces two optional maps at 0 and 32,
three string vectors at 64, 88 and 112, nine optional strings from 136
through 328 and four maps at 352, 376, 400 and 424. The arm at
`0x158b188` consumes the host map used by the route lookup. The last
map has 72-byte values with recursive array and ordered object cleanup.
The fixture uses published serde_json with preserve_order only to test
layout. Exact field names, key types and serialization rules cannot be
deduced from these drops. The probe exposes a second reader call to retain
the caller argument. [Earlier builds](earlier.json) gave 593 and 601 bytes
with the caller elided and with an indirect call, respectively.

[Two builds](validation.txt) reproduce 524 of 600 raw bytes and all 524
non-relocation bytes of the initializer. The [verifier](verify.py)
checks all 19 relocation destinations, including the shared config,
template, both locations, error table and caller-tracked reader.
[Records](records.json) and [compiler bytes](rebuilt.hex) retain the
full comparison. Only the four bytes per compiler relocation are masked.
Six new sysroot functions total 2,411 bytes, including the payload cleanup.
Thirteen rechecks receive no credit. Their comparisons establish local
body equality, with additional call bindings for both enclosing map drops.

The 1,049-byte reader differs from the 1,019-byte target. The probe inlines
home expansion and leaves the decoder opaque. The recursive extra-value
cleanup measures 369 against 537 bytes. Both raw pairs remain in
`unmatched`. No transitive decoder, whole-component or linked identity
claim.

## Replay

```sh
p=research/work-items/RE-001-node115-foundation-settings
for i in a b; do
    w=work/monitor-settings-$i
    CARGO_TARGET_DIR="$PWD/$w/deps" cargo +1.95.0 build --offline --locked --release -j2 \
        --manifest-path "${p%-settings}-map-helpers/Cargo.toml"
    bash "$p/build.sh" "$w/build" "$w/deps/release/deps"
    python3 -B "$p/verify.py" "$w/build"
done
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml \
    --features tokio-supervision -j2
```
