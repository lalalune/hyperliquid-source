# RE-012 / Issue #3911 · IP alert configuration write errors

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 486bfa4129. All addresses are ELF VAs. The question was which
operation owns the previously unregistered 0x4773fc0 entry in the
[transport inventory](../RE-012-node115-transport-mapped-inventory/inventory.tsv).

## Observations

In the 862-byte writer at 0x4773b90 the nine-byte comparison at
0x4773bbd returns success for /dev/null. The final extension is checked
against rmp at 0x4659e5 by 0x159fca0, also used by the
[reader](../RE-012-node115-ip-config-reader/README.md). At 0x4773cc0
the serializer stores 0x01000400. It calls 0x477be60 with count one.
That routine tests 16 and 65536 and writes the map16 marker 0xde on
the intermediate branch. The flag at stack offset 11 enables the
27-byte key bucket_limit_mult_threshold at 0x7e1c4f. The unsigned
value goes to 0x47789c0. The fallback allocates 128 bytes and passes
two spaces at 0x7e1594 to the pretty JSON serializer. After successful
serialization the writer prepares the parent via slot 0x64e0028 and
only then calls the staged writer via 0x64e09e8.

The direct calls at 0x4773e39 and 0x4773e8e select JSON and MessagePack
diagnostics respectively. Both reference the same savep template at
0x44e417. Their error formatters resolve through distinct slots to
[JSON Display](../RE-002-node115-json-error-tables-link/linked-comparison.json)
and [MessagePack encode Display](../RE-009-i3910-storage-relocations-wave4/comparison.json).
The latter closure calls 0x4775180 on unwind. This glue handles the
owned buffer and the I/O error variant, passing the latter by address
at offset 16 to 0x4775060. The shared formatter, path adapter and I/O
destructor also reproduce outside compiler relocations.

## Rust interpretation and limits

[The file store](../../../src/net-utils/src/rate_config/file.rs) previously
encoded every path as JSON and propagated bare serializer errors. The
new savep specialization selects named MessagePack or pretty JSON,
decorates each failure and short-circuits the null device. The tracker's
normal path still ends in .json. The generic Rust names and the use of
rmp-serde 1.3.0 with rmp 0.8.15 are inferred. The earlier synthetic
[staging implementation](../RE-012-node115-ip-config-file/README.md)
still has its own home and move semantics.

[Rebuild](rebuild.py) compiles the savep function verbatim with the
previous reader's AlertConfig, other reader roots and compile-only
directory and staging boundaries. The driver retains addresses only.
The writer itself remains unmatched at 1,482 versus 862 bytes.
Its complete comparison is retained. The source calls at displacement
offsets 1122 and 1406 select the two distinct closures by their actual
object symbols. The raw target bytes in records.json are evidence only.
The rebuild reads no node bytes.

| Independent comparison | Length | Raw equal | Outside relocations | Fields |
| --- | ---: | ---: | ---: | ---: |
| 0x4773fc0 MessagePack error adapter | 185 | 155 | 149/149 | 9 |
| 0x4775180 rust-core drop glue | 70 | 62 | 62/62 | 2 |

During publication upstream 166a594cb0 registered both addresses in
exact-copies.json under storage and node-runtime. This packet leaves
those registrations alone and claims zero additional windows. The
comparisons here use the IP writer's own two closures and its own drop
glue. They do not rely on any other instance or certify the upstream
copy assignments.

Only four-byte PC32, PLT32 and GOTPCREL fields from the source objects
are excluded. No operands are placed. Each comparison covers
one complete FDE and STT_FUNC. The 32 exception-table bytes agree for
the adapter and both sides lack a table for the drop. The saveX build
changes both templates while preserving the instructions. Both are
rejected. The JSON adapter at 0x4773ef0 is independently compared here
but already has a registration elsewhere. All five supporting rows
remain uncredited here. External helper identities rely on call roles,
symbols and resolved slots. No transitive or component identity is claimed.
The next question is how the parent outlines the map and JSON serializers.

## Evidence

- Change types: non-ui
- Proof of change: [Object bytes](rebuilt.hex), [calls and comparisons](records.json), [corruption controls](../../../tests/test_transport_a_savep_115.py) and [fixture tests](../../../src/net-utils/src/rate_config/file_tests.rs).
- Test results: [Offline log](offline.log) includes two independent rebuild checks and selected Rust test output.
- Runtime logs: [Static and synthetic tests](offline.log). Neither capture nor comparison driver was executed.

Run at the checkout root with Python 3.12, Rust 1.95.0, edition 2021,
opt-level 3, ThinLTO, overflow checks and tikv-jemallocator 0.6.0.
The model and driver use two codegen units each. The crate tests use
their ordinary test profile. Disassembly used GNU objdump 2.42.

```sh
d=research/work-items/RE-012-i3911-a-savep
for run in 1 2; do
    w=$(mktemp -d work/savep.XXXXXX)
    python3 -B "$d/rebuild.py" "$w"
    python3 -B "$d/verify_savep.py" "$w"
done
objdump -d -Mintel --no-show-raw-insn --start-address=0x4773b90 --stop-address=0x4774079 artifacts/node/115/hl-node
python3 -B -m unittest discover -s tests -p test_transport_a_savep_115.py -v
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --features rate-files
python3 tools/byte_window_overlaps.py
(cd "$d" && sha256sum --quiet -c MANIFEST.sha256)
```

## Previous source pins

The ip-config-file and rw-observers manifests track live net-utils
sources. Their four source pins were refreshed after the rate-files
tests. The original source hashes below refer to 486bfa4129. The old
comparison artifacts still describe their original builds. No fresh
reproduction of those historical packages is claimed.

```
736ce04a29d493843241e03107b05cccd477ce544c8354dae8a16ebf4c579a94  src/net-utils/src/rate_config/file.rs
8b7eda2b9398be85306058c51a993405a9d7dfdd3a933f1280b5df4ebf3f514f  src/net-utils/src/rate_config/file_tests.rs
9565a36916d71f0d1b4290937f9abc90c9fc3f9ec9747b50fc90fb1eb9333737  src/net-utils/Cargo.toml
48e6630d3c88a51f9181277969725b1ea753fcd7000ac0cdce6258042c02f4e8  src/net-utils/Cargo.lock
```
