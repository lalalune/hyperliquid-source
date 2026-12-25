# RE-011 #3918 · Storage decoder failure dispatch

HyperEVM storage adapter on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout 06c2f44748331e8d9949a20454a9f90b9587dfbe.
Linked ELF VAs throughout. Static analysis only.

## Reproduce

From repository root with Python 3.12.3, pyelftools 0.33, Capstone 5.0.7,
Rust 1.95.0 and the cached crates.io rmp 0.8.14 archive (MIT, checksum
verified before reading its unmodified src/marker.rs), run

```sh
mkdir -p work/i3918
p=research/work-items/RE-001-node115-storage-value-decode/error-dispatch
python3 "$p/replay.py" >work/i3918/check-dispatch
diff -u "$p/comparison.txt" work/i3918/check-dispatch
c=src/node115-storage-value-decode
rustfmt +1.95.0 --edition 2021 --config skip_children=true --check "$c/probes/dispatch.rs"
cargo +1.95.0 test --offline --locked --manifest-path "$c/Cargo.toml"
```

The independent standalone probe is staged beside the licensed marker module
under ignored work/. No Cargo dependency or lockfile change. The replay
includes [the prior UTF-8 comparison](../string-utf8-identity/README.md).
Only synthetic inputs run on rebuilt code.

## Evidence

Change types: non-ui
Test results: nine crate tests and rustfmt passed. [Replay](replay.py)
compares two builds, eleven synthetic results and single-bit corruption
at each byte of the four functions.
Proof of change: [comparison](comparison.txt) includes full unlinked,
placed and target bytes, signed table offsets, descriptors and slot targets.
Runtime logs: [offline output](comparison.txt).

The storage wrapper at 0x3d4821b references slot 0x64e0a40 resolving
to 0x5c3ee30. The [archive comparison](../../RE-009-node115-stored-archive-errors/README.md)
already registered this dependency with 21 masked fields. This independent
build uses those recorded destinations in RELA order. It verifies literal
bytes, computes all nine PC32 entries at 0x944260 from object addends,
and follows the function references into the rebuilt objects. Tag 7 enters
0x5c3ef0f, stores a reference to payload +8, pairs the stack reference with
0x5c3ed40, loads the writer pair and passes descriptor 0x4426db and the
argument at rsp+8 to fmt::write via 0x64df6f0. Tags 0 and 1 share one
I/O callback. Tag 5 passes a borrowed string through Formatter::pad.
The exact set of variants reachable from any individual reader is open.

## Implementation and comparison

Plain optimized PIE produced 448 bytes. ThinLTO with 16 codegen units
and saved objects produced the following complete FDE matches using
S + A - P with no masks. Placements are supplied, not predicted.

| Start | Function | Raw equal | Resolved |
| --- | --- | ---: | ---: |
| 0x5c3ee30 | dispatch | 377/454 | 454/454 |
| 0x5c3ed30 | I/O | 6/9 | 9/9 |
| 0x5c3ee10 | string | 20/23 | 23/23 |
| 0x5c3ed40 | encoding | 114/137 | 137/137 |

## Results and limitations

The probe retains the earlier u64 index model. Ordinary Utf8Error refers
to usize Display on this toolchain. The separate std I/O body at 0x5ca84b0
has 18 differing bytes against its registered source. Both hashes and the
offsets are retained. Dynamic writer implementations, transitive closure,
unwind equality and whole ELF remain open. Supplement the existing
storage error comparison only. No new coverage or gate requested.
Next compare the tag-2 marker callback at 0x5c3e4f0 and its table.
