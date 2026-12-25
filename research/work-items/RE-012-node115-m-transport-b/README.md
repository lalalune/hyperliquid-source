# RE-012 #3911 — net_utils caller locations on #115

Can a fresh Rust link reproduce the complete caller records behind transport
code references, including the data reached through their relative relocations?

Base e19bacc9b70d89f3363025e9c1c03c364461c88c, Linux x86-64, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The local RE-012-tcp-stream-frame-lz4-115 README identifies lalalune/hyperliquid-source
issue 3911 as transport acceptance. The catalogue assigns net_utils to transport,
has no reference seeds and shows 3/4 gates. The technical gap is valid.
Live authorship and issue status were unavailable offline.

## Evidence

Run from the repository root with the indexed target available.

```sh
p=research/work-items/RE-012-node115-m-transport-b
python3 "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Python 3.12.3, pyelftools 0.32, Capstone 5.0.7, rustc +1.95.0
(59807616e), bundled rust-lld 22.1.2, GNU binutils 2.42.
Initial recording used python3 "$p/replay.py" --record. The standalone replay
generates independent MIT Rust probes in a temporary directory under work,
runs the following commands there and compares all three outputs bytewise.

```sh
rustc +1.95.0 --edition=2021 --crate-type=lib --emit=obj -Cpanic=abort -Crelocation-model=pic -O lib.rs
"$(rustc +1.95.0 --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld" -flavor gnu -shared lib.o -o sites.so
```

## Observations

The linked static references resolve via 72 R_X86_64_RELATIVE entries to
36 distinct Location objects and then 12 strings. All 68 target records
match 24/24 raw bytes each, including the zero pointer slot. No masks.
The comparison separately requires type 8 with zero symbol index and the
exact target addend derived by unique full string lookup. Each file name
includes the terminating NUL in the comparison, excluded from the Rust length.
The 12 strings total 365 bytes. The 80 candidate intervals total 1,997
distinct bytes and intersect no research/data-windows/*.json data_windows
interval at the base revision. linked.bin packs unique rebuilt objects only.
Repeated target copies share source offsets in candidates.json.

For example the LEA at 0x2a644c7 reaches 0x644aed0, whose addend 0x436a80
selects net_utils/src/async_sleep_retry.rs, length 34, line 30, column 44.
records.json lists linked symbol, location and string VAs in that order.
Each xref gives FDE start, exclusive end, instruction VA, bytes and operands.
One LEA per object was decoded from the indexed FDE start. This is not a
complete CFG or callsite census. The accepted array records the six negative
tests in order, adjacent 24-byte slot, nearest different file pointer and
contents, addend plus one, wrong relocation kind, flipped line bit and
damaged filename. All 408 rejected.

## Inference and limits

The matching compiler layout, reference starts and resolved strings support
caller-location identity. Paths and coordinates are fixed hypotheses from
target inspection, not independent predictions of original source lines.
The compiler generated the layout, lengths, strings and relocations without
importing target bytes. This extends the foundation base/src probe approach
to transport and checks the linked graph. Prior RE-012-i3911-transport-fp-relocations-wave4
addressed code relocations. This packet covers data only, with no vtable,
caller behavior, absolute linked address, full module or gate claim.

make doctor ran. make verify stopped at the preexisting tools/elf_index.py
packet digest mismatch. No captured code executed. Registry and full checks
remain with integration.
