# RE-011 #3922 Rust ownership transfer in RPC array error readers

Linux x86-64 node #115 evm-rpc, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 12f4fc1556abc92a9b2413b02624424aa7d8856d. Standalone MIT Rust probe.

## Reproduce

From repository root, Python 3.12.3 with pyelftools 0.33, GNU readelf and
rustc 1.95.0. No dependencies beyond the sysroot for reader.rs. check.py
runs rustc --edition=2021 -O -Coverflow-checks=yes with --crate-type=lib
--emit=obj twice and --test separately. Only the synthetic test executes.

    p=research/work-items/RE-011-evm-raw-forward-115
    for x in array-error-unwind array-reader-abi; do
        python3 "$p/$x/check.py" >work/i3922-replay.log && cmp "$p/$x/offline.log" work/i3922-replay.log || exit 1
    done
    (cd "$p/array-reader-abi" && sha256sum -c MANIFEST.sha256)
    cargo test --offline --locked --manifest-path src/node115-raw-hex-decoder/Cargo.toml --target-dir work/i3922/test

## Evidence

Change types: non-ui

Proof of change: Previously the reader comparisons in array-number-position
compared target copies to one another. A preliminary Rust by-value Code
transfer used a stack copy. Passing the owned slot under an unwind guard
recovers the tail transfer and both cleanup edges. reader.rs independently
implements this ABI hypothesis with a slice at +24 and cursor at +40.
The three preceding words stand for unexamined state.

Runtime logs: offline.log records full target and compiler bytes, two-build
object hash, RELA offsets, symbol roles and decoded ELF destinations.
The two peek bodies at 0x16ffc80 and 0x5c50df0 include a checked increment
and clamp. Their overflow references both point to 0x64c24e0, whose
RELATIVE relocation and length identify the vendored serde_json/src/read.rs
location 580:59. The source probe has its own panic location. Current
at 0x17009c0 and 0x5c52670 uses the exact cursor. See array-error-unwind
for the target slot resolutions, protected ranges and nested release path.

Test results: Four complete FDE bodies, zero raw-equal, four matching
outside RELA fields, zero unmatched. 272/346 bytes raw equal and 250/250
equal outside 24 four-byte PC32, PLT32 and GOTPCREL fields. Each displacement
is checked against the expected destination separately. Two builds identical.
The four compiler LSDA sections match 120/120 bytes including padding.
All four FDE instruction tails including padding match 108/108 bytes
(offsets 21..48). FDE headers and pointers checked separately for size,
code and exception table, no full CIE or linked layout identity claim.
Opcode and LSDA offset mutations rejected for each. The synthetic receiver
took ownership 11 times and a custom I/O witness dropped exactly once
in all 14 cases including overflow and bounds panics. Invalid cursor
cases are probe controls only. All four decoder Cargo tests passed.

No new registry entries or gate requested. Existing dependency rows
json-reader-error-copies and json-read-positions cover these extents.
This compares wrappers only. The local position and drop helper code,
the external syntax implementation, panic metadata and final link are
outside the compiled match. Next compare the position helper's two
dispatch calls and selected vector loops at 0x4756330 and 0x47565d0.
