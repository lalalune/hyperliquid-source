# RE-001 / #11358 / #3929: recyclable WAL physical headers

Component: storage/restart formats. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base checkout: `2b192d47d2b62599ba324001dde57666ade305d0`; fetched origin/main:
`ac7137e7e36c2a28c2816aa10296253ba150bc97`. Relevant inputs are unchanged
between those revisions (see `checks.json`). Prior commits are preserved.

The current Rust `ordinary_wal_records` reader rejects types 5–8. This packet
closes that **physical-header decoder gap in a standalone comparison**, without
changing the integrated reader. An independently authored Rust decoder agrees
with the licensed public RocksDB parser prefix for 499 buffered-frame cases.
No captured executable was run. No acceptance gate or full restart claim.

## Native checkpoint path and layout

The existing native adapter is present; the issue's older file-store description
is not treated as current evidence. Five complete ELF/FDE ranges from the prior
checkpoint/WAL packets are reauthenticated against the target. Their corresponding
linked public dependency bytes also compare exactly, with no masks; this is
existing dependency evidence, not new Rust byte-match credit. See `measurements.json`.

Fresh selected instructions in `instructions.tsv` establish:

- At `0x1696f0f`, the shard checkpoint caller supplies zero in edx (flush threshold),
  then calls via `0x64e20d0`. The prior checkpoint-copy packet records the wrapper
  and vtable path to `CreateCheckpoint` at `0x61e6b70`; this packet rechecks that
  complete function body, not the entire indirect-call/relocation chain.
- `0x61e6df7..0x61e6e0b` removes trailing slash characters via `find_last_not_of`.
  The public native implementation stages in the resulting directory plus `.tmp`,
  copies the inventory, then renames it into place. This is a native directory
  checkpoint, not a custom encoded state-file wrapper.
- `0x61e7454` calls `CreateCustomCheckpoint` at `0x61e5b60`. The live-file
  inventory at `0x5dd0dd0` receives the flush policy; the threshold branches at
  `0x5dd0f2c..0x5dd0f39` are retained. `0x5dd2ee8` records a WAL size and
  `0x5dd2ef1..0x5dd2ef6` marks the last sorted WAL for trimming.

The existing `RE-009-current-manifest-pointer-115/checkpoint-copy` packet
establishes selected MANIFEST bytes plus a regenerated CURRENT pointer in the
private shard directory. `RE-009-checkpoint-flush-or-wal-115` records a public
source reference fixture where a retained WAL carries unflushed writes; that
fixture was **not rerun here**. We independently checked its native range hashes
and selected instructions. A decoder consuming such retained files must handle
the selected WAL format. The observed node caller requests flushing; neither
that observation nor this packet establishes that the node enables WAL recycling.

## New static observations

Coordinates are ELF virtual addresses; replay resolves them through ELF mappings.
The containing `ReadPhysicalRecord` FDE is `0x5f01a30..0x5f01e7d`.

- `0x5f01a7a..0x5f01a94`: types 5–8 require an eleven-byte header, versus seven
  bytes for ordinary types. The length word at +4 excludes the header.
- `0x5f01b30..0x5f01b37`: fixed32 at +7 is zero-extended and compared against
  the full expected 64-bit log number at reader +0x68. Mismatch returns code 13
  at `0x5f01cf3`, without consuming the buffer, before length/checksum validation.
- `0x5f01b3d..0x5f01b4d`: matching recyclable records consume `11 + length`.
- `0x5f01cfe..0x5f01d2c`: unmask subtracts `0xa282ead8` and rotates left 15;
  checksum coverage begins at +6 and includes type, four log-number bytes and
  payload. It excludes the checksum and length fields.
- `0x5f01d60..0x5f01d69`: with compression disabled the returned slice starts
  after the selected header and has the encoded payload length.

## Comparison and replay

From the repository root:

```sh
python3 research/work-items/RE-001-i11358-w26-recyclable-wal-header/replay.py
(cd research/work-items/RE-001-i11358-w26-recyclable-wal-header && sha256sum -c MANIFEST.sha256)
```

Replay writes only transient outputs below `work/w26-recyclable-wal/`. It checks
the target digest, actual FDE bounds, selected instruction bytes, linked dependency
bytes, input hashes and saved outcomes. It compiles `decoder.rs` with
`rustc --edition=2024 -C opt-level=2`, and the reference with
`g++ -std=c++17 -O2 -Wall -Wextra` plus the vendored RocksDB include directories.
Exact tool versions are recorded in `measurements.json`. No Cargo dependencies,
network, captured machine-code execution or byte transplantation are involved.
Compilation is sequential (one build at a time).

The reference is the verbatim prefix of vendored `db/log_reader.cc` from
`ReadPhysicalRecord` through `buffer_.remove_prefix(header_size + length)`;
replay extracts it, records its hash, and adds the uncompressed return. The small
C++ harness supplies a Slice, a table-based CRC32C and a no-more-input adapter.
Rust uses bitwise CRC32C. Both check the standard `123456789` CRC32C vector.
The upstream source retains its Apache-2.0/GPLv2 and LevelDB notices in the vendor
tree; generated extraction remains under work/. Authored packet code is MIT.

Deterministic generated format fixtures (not captured production state) cover
ordinary/recyclable types, empty and 32-KiB-boundary payloads, header truncation,
log-number boundaries, old-record precedence, CRC/byte changes and trailing
buffer bytes. A seed fixes 160 additional valid cases. `case-results.tsv` retains
all result codes and consumption lengths; `measurements.json` hashes complete
input and output streams including payloads. Reference/Rust results match 499/499.
The unchanged baseline rejects the recyclable FULL case with
`UnsupportedRecordType(5)`. Deliberately incorrect Rust variants differ in 244
(header size), 12 (expected-log narrowing), and 220 (CRC coverage) cases.

## Checks and limits

`make doctor verify` passed, including 9,660 prior packet manifests and 70,595
entries. Doctor reports analysis ready but exact rebuild not ready. Full
suite/catalogue checks are assigned to the coordinator. No inventories, literals,
registries, generated catalogues or shared implementation were changed.

This is a one-buffer, checksum-enabled, uncompressed physical-frame projection.
EOF/truncated-header handling uses the declared exhausted-input adapter, not the
native filesystem reader. Full block refill, FIRST/MIDDLE/LAST reassembly,
recovery modes, compressed records, native allocations, target execution, Rust
machine-code identity and real-state restoration remain unmeasured. The reference
projection is not a complete RocksDB build. No claim of byte-equivalent Rust,
whole-node restart, default recycled-WAL use, or issue closure is made.

Next: establish the node's actual WAL-recycling option at DB open before wiring
this format into an integrated restart reader; separately reconstruct block refill
and recovery-mode decisions with native-backed evidence.
