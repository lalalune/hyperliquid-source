# RE-005 #3912 · #115 numeric identifier caller boundary

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf. Boat's automatic
fast-forward failed on the missing owners.tsv.gz LFS object. Unrelated
working tree updates are excluded. The assigned crate was unchanged
between HEAD and origin/main at inspection.

## Evidence

Change types: non-ui

Test results: Linux AMD64, rustc 1.95.0, Capstone 5.0.7. From repository root:

```sh
make doctor
make verify
p=research/work-items/RE-005-node115-part-action-wire-07-proof
cargo +1.95.0 test --locked --offline -j2 --manifest-path src/node115-msgpack-number-identifier/Cargo.toml --target-dir work/aw07/build
python3 "$p/verify.py" >work/aw07/replay.log
cmp "$p/offline.log" work/aw07/replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: cargo.log records nine passing Rust tests including the prior
8,579 frozen cases. offline.log records the static comparison and mutation.
Doctor reported analysis ready and exact rebuild unavailable. Import and
packet verification passed. No captured code ran.

Proof of change: src/node115-msgpack-number-identifier is a standalone
dependency-free Rust library. Its lib.rs decode consumes an internal marker,
data and payload. Tests in lib.rs use RE-010-action-msgpack-number-identifier-115
cases.tsv, and tests/adversarial_115.rs covers dispatcher boundaries.
Neither input interface represented a missing marker or counted a fresh
wire byte. New src/wire.rs composes that dispatcher with the caller prefix.
tests/wire.rs distinguishes the two EOF stages and checks cursor and range
boundaries. RE-010-action-msgpack-identifier-115 previously treated the N2
helper as a contract. Here copies.tsv supplies lookup addresses across N1–N5.
The verifier uses repository ELF readers and checks those addresses against
actual .eh_frame, instructions and R_X86_64_RELATIVE records.

## Observations

All 13 selected 1,769-byte FDEs share the checked prefix and return paths.
At +0xa/+0xe the code loads the cached pair and at +0x13 writes sentinel 1.
When the old marker equals 1 it tests length at +0x18 in the reader, advances
the pointer at +0x10 and decrements length for a fresh byte. Empty input
takes +0x43 to +0x302 and stores a static pointer. Positive and negative
fixints reach +0x98 with marker 0 and 0xe0 respectively. The 225-entry
tables each direct 15 entries to +0x92 including the two cached fixint tags.
The call at +0xa2 passes edx/ecx, then returns via +0x510. For example
0x1af3c12 uses slot 0x64e3f30 resolving to 0x33fc5f0. Its payload EOF LEA
at +0x1fd selects 0x64622f0, while the caller selects 0x641ccb0. Eight of
13 pairs differ. The unsigned visitor at 0x3663820 compares against 91
and branches above it. The verifier reads all five bounds from cmp/ja.

The prefix fingerprint covers relative intervals [0,0xb0), [0x309,0x312)
and [0x50d,0x51b), excluding table and slot disp32 at +0x84 and +0xa4.
The separate +0x302 LEA supplies the third RIP reference. All three
referents are used directly. No Rust byte equality is claimed.
Replacing the N2 uint8 table entry with the reserved entry in memory
still lands on an instruction boundary but fails the scalar destination check.

## Interpretation and limits

The cache API uses the original wire byte as a value-level representation
of a valid peek. Unused data for non-fixint scalar tags is immaterial to
decode. None denotes a handoff, with no claim about subsequent consumption.
EOF addresses are static identities, excluding error layout and formatting.
The comparison uses static expectations plus the prior numeric visitor
semantics, with 519 cases per caller (empty, both states for all 256 bytes,
two uint8 bounds and one short uint16 per state). It checks Rust results,
not dynamic traces. No named sibling enum, invalid cache state, container
processing, signing or full action equivalence is inferred. No new
registerable compiler window or progress gate is proposed.
