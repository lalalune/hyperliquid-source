# RE-012 / Issue #3911 · Writer delay collision helper

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 03b5110ab5. The [transport inventory](../RE-012-node115-transport-mapped-inventory/inventory.tsv)
identified 0x477c6b0 as a source-cited gap. This packet attributes one
rust-alloc dependency window to the transport report.

## What the call establishes

At 0x476be78 the collector takes the address of the vector at rsp+8.
The direct call at 0x476be7d reaches the FDE 0x477c6b0..0x477c872.
After the call the collector reloads the length from rsp+24 before
comparing with 64. Inside the helper the first scan compares lengths
at 0x477c720, then bytes at 0x477c737. The compacting scan repeats
those comparisons at 0x477c7ec and 0x477c801. Equal rows exchange the
owned string and all three payload words. See the [earlier observation
of the two scans](../RE-012-node115-lock-report-collisions/README.md).

The [existing Rust handler](../../../src/net-utils/src/rw_lock.rs)
swaps the incoming and retained rows in Vec::dedup_by. Its inferred
WriterDelay layout and last-row policy reproduce the helper without
source changes. A [crate test](../../../src/net-utils/src/rw_lock/tests.rs)
checks empty input, prefix keys, embedded zeros, UTF-8 and preservation of
count, negative zero and NaN bits across both scans. Payload meaning and
the sort order before this call cannot be recovered from this body alone.

## Static comparison

The [verifier](verify_collapse.py) extracts the actual type and handler,
compiles them with a retained function pointer and follows the wrapper's
relocation to the complete alloc STT_FUNC. Rust 1.95.0, edition 2021,
opt-level 3, ThinLTO, overflow checks and tikv-jemallocator 0.6.0 are
used. Four and sixteen codegen units give identical 450-byte objects.
The one-unit exploratory build inlined the helper in a 473-byte wrapper
and receives no credit.

[Records](records.json) compare [unlinked compiler output](rebuilt.hex)
against all 450 target bytes. All 434 bytes outside four GOTPCREL fields
agree raw. Both bcmp references at offsets 137 and 339 use the import
at 0x64df9f8. Both _rjem_sdallocx references at 217 and 417 resolve
through 0x64df4a0 to 0x635de30. No operand is placed. There are no
other references or LSDA. The caller, sorting functions and component
identity remain open.

## Evidence

- Change types: non-ui
- Proof of change: [Comparison](records.json) and [corruption tests](../../../tests/test_transport_a_collapse_115.py).
- Test results: [Offline log](offline.log) covers two independent compilations and the crate tests.
- Runtime logs: [Offline checks](offline.log) only. No driver or captured executable was run.

The dependency build uses the locked vendored manifest from the channel
packet. The earlier rw-observers manifest followed the live test file.
Its previous pin was
`0ebdc94fb57ea444febe896f2e005ba10f2d9fe42fb18acb81bdb85d302d52db`.
The historical comparison remains unchanged.

~~~sh
d=research/work-items/RE-012-i3911-a-collapse
w=$(mktemp -d work/collapse.XXXXXX)
RUSTFLAGS=-Csave-temps cargo +1.95.0 build --release --offline --locked --manifest-path research/work-items/RE-012-i3911-a-frame-send/Cargo.toml --target-dir "$w/deps"
for units in 4 16; do
    python3 -B "$d/verify_collapse.py" "$w/$units" --deps "$w/deps/release/deps" --units "$units"
done
python3 -B -m unittest discover -s tests -p test_transport_a_collapse_115.py -v
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --features channels,rate-files,profiled-lock
python3 tools/byte_window_overlaps.py
(cd "$d" && sha256sum --quiet -c MANIFEST.sha256)
~~~
