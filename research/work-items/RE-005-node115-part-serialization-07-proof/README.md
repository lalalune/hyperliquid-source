# RE-005 #3907 · fixed20 tag 2 and exact allocation

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Worker part-serialization-07. Independent MIT Rust and static analysis.
ELF virtual addresses. The tested commit contains this packet.

## Observation

The earlier RE-005-fixed20-record-encoder-115 packet attributes the byte
source to entry RCX. This misses a second definition. In 0x5823db0,
RBP receives [RSI] and RSI receives [RBP+8] for count. The signed table
at 0x935c44 selects 0x5823e67, calling 0x5967e80. On success the parent
requests the count in RDI via slot 0x64df480. The null edge goes to
0x58241b1 with 1 and the count passed to the failure helper before any tag store.

Entry RCX survives in R15 until saved at [RSP+16] at 0x5823ee3.
**0x5823eec reloads R15 from [RBP+8]** before table 0x935c58 selects
0x5823fdb. The byte arm commits 02 and length 1, then moves R15 to RSI
at 0x5823ffc and calls 0x5967d90. The writer takes its prefix from RSI+32
and four words at offsets 0/8/16/24. Its vector begins at RDX+16
(parent RSP+24), beyond the saved RCX slot. The verifier checks RBP/R15
writes on the selected path under SysV register preservation. Redirecting
the reload to R14 leaves only the stale entry definition and fails the check.

## Inference and scope

For a stable descriptor and immutable payload, one borrowed Record suffices.
The initial 1 plus 20 plus four widths in {1,3,5,9} gives 25..57.
The counted capacity covers every intermediate write including marker bytes.
The standalone src/tag2.rs module (compiled by examples/tag2.rs) exposes encode_tag2, which uses try_reserve_exact and returns a safe refusal at
the first request. Native failure ABI, allocator identity, unwinding,
descriptor changes, other arms and application semantics remain open.
The existing consensus wire_codec starts this variant at capacity 40.
This work tests exact request behavior within the assigned crate only.

Cargo.lock and the root manifest select sibling node115-varint-buffer-writer
and node115-varint-size-state. The nested scalar snapshot and counter adapter
are outside this build. The probe measures real System requests and can
refuse the first one. No captured code runs.

## Evidence

Change types: non-ui

Test results: From repository root on Boat Linux AMD64, run

```sh
s=src/node115-fixed20-record-encoder
p=research/work-items/RE-005-node115-part-serialization-07-proof
make doctor
make verify
cargo +1.95.0 test -j2 --offline --locked --manifest-path "$s/Cargo.toml" --target-dir work/t07
rustfmt +1.95.0 --edition 2024 --check "$s/src/tag2.rs" "$s/examples/tag2.rs"
python3 "$p/verify.py" >work/replay07
diff -u "$p/offline.log" work/replay07
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: Five existing tests plus release example tag2 over the
Cartesian product of eight unsigned boundaries in four positions. A static
reference derived from the checked instructions predicts request size,
tag, prefix, little-endian payload and capacity. All 4096 successes and
4096 refusals match. Four in-memory corruptions fail after digest validation
(reload register, displacement, tag and table). Crate-wide fmt also reports
pre-existing formatting in tests/node115.rs, left untouched.

Runtime logs: offline.log retains tool versions, FDEs, selected disassembly,
negative controls and Rust output samples. Seven indexed FDEs are decoded
from .eh_frame with direct jump destinations checked locally. Only the
selected dispatch and success path are interpreted. No normalized bytes,
compiler identity, new registration candidate or gate credit claimed.

An initial in-place edit failed make verify because the prior packet pins
src/lib.rs. Both original files were restored. The example imports the
new module directly and links the unchanged library. No root API change.
