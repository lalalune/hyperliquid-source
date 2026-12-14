# RE-009 · From EVM checkpoint rows to LtHash records

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.

The [Rust implementation](../../../src/node115-db/checkpoint-hash/lib.rs)
connects prefix scans to the three input encodings left open in
[RE-011](../RE-011-evm-db-checkpoint-hashes-115/README.md). It reuses
the [account findings](../RE-001-node115-account-decoder-admission/README.md),
the existing storage value decoder and the
[ABCI LtHash implementation](../RE-009-node115-lthash-homomorphic-and-hardfork-version/README.md).
The [probe](probe.rs) supplies an immutable RocksDB view.

## Static observations

The calls at 0x38c2867, 0x38c2899 and 0x38c28c8 select the following
constructors. Tag 1 copies a supplied 2064-byte record alongside the
248-byte descriptor. Otherwise each constructor passes 1,000,000 to
its scan. A shorter key or different prefix ends iteration. Within
the prefix, wrong key widths and failed decodes skip the row.

| Prefix | Total key width | Constructor | Scan | Decode | Batch or tail | Row stride |
| --- | ---: | --- | --- | --- | --- | ---: |
| Ea | 22 | 0x3c27f30 | 0x3d4acf0 | 0x3d48330 | 0x3d4be10 | 96 |
| Ec | 34 | 0x3c284f0 | 0x3d4b410 | 0x3d484f0 | 0x3d4bb90 | 40 |
| Es | 54 | 0x3c28210 | 0x3d4a640 | 0x3d48180 | 0x3d4c090 | 88 |

Ea and Es reject tag 1. Ec takes tag 5, including a checked code
path for EF 01 with length 23 and third byte zero. Both a full batch
and a nonempty tail reach the fold. Following the capacity shift by
ten, the respective paths continue through these helpers.

| Prefix | Dispatch | Worker | Row loop | Encoder |
| --- | --- | --- | --- | --- |
| Ea | 0x3d9c4c0 | 0x3ebe630 | 0x43d79b0 | 0x3c29090 |
| Ec | 0x3d9d480 | 0x3ec15a0 | 0x43d7720 | 0x3c29210 |
| Es | 0x3d9da90 | 0x3ebe950 | 0x43d7470 | 0x3c29370 |

Each reaches 0x36c6100 with a contiguous element. The resulting
record has 2048 XOF bytes, one at +0x800 and element length at +0x808.
The following field names are interpretations of the copies and swaps.
The two prefix bytes and MessagePack framing are excluded.

* Ea concatenates 20 address bytes, 32 big-endian balance bytes,
  eight big-endian nonce bytes and 32 unchanged code hash bytes.
  The 72-byte value begins at row offset 24.
* Ec appends original code to the 32-byte hash. The pointer and length
  at +0x38 and +0x40 and original length at +0x50 bound the slice.
  Analysis padding after a short PUSH stays out of the hash.
* Es concatenates 20 address bytes, a big-endian 32-byte slot and a
  big-endian 32-byte value. The buffered slot starts at zero, the
  address at +32 and the value at +56. Slot reversal on input and
  output cancels. The value conversion goes through 0x43bee90.

## Comparison and limits

[Records](records.json) preserve target ranges and hashes, rebuilt
symbol roles, calls and displacement checks. [Raw object bytes](rebuilt.hex)
precede normalization. Each admitted relocation covers just its four
bytes with addend -4 (PC32, PLT32 or GOTPCREL). The two source locations
retain path differences. The target at 0x646ec98 has
`z_vendor/revm-bytecode/src/bytecode/mod.rs:342:25`. Published
revm-bytecode 41.0.0 agrees on the suffix and coordinates. Other
versions also share them, so the revision is open. At 0x647a740 the
core suffix is `library/core/src/iter/traits/accum.rs:204:1`.
The call to 0x43bd550 checks the endpoint only.

| Role | Entry | Equal raw bytes | Normalized |
| --- | --- | ---: | ---: |
| Account element | 0x3c29090 | 346/384 | 384/384 |
| Contract element | 0x3c29210 | 297/351 | 351/351 |
| Storage element | 0x3c29370 | 276/312 | 312/312 |
| Vector pair drop | 0x3d102b0 | 40/48 | 48/48 |
| Concatenation | 0x3d9e820 | 371/406 | 406/406 |
| Reserve, previously counted | 0x43bd910 | 130/142 | 142/142 |
| Word reversal, previously counted | 0x43bee90 | 190/198 | 198/198 |

Only the first three add first-party windows. Initial dynamically
grown buffers produced 354 and 296 bytes for Ea and Es. Filling fixed
arrays before copying recovered both sizes. A tuple with the address
first still read the slot at +24 despite matching length. The explicit
slot-first layout follows the observed offsets.

The local scan streams values and merges records at the threshold.
It propagates iterator errors. Native thread scheduling, allocation
and error handling, historical database versions, cache freshness,
chain state roots and whole-binary identity remain open. The fixture
uses smaller fold thresholds to exercise multiple batches and a tail.
It does not populate a million rows.

## Evidence

Change types: non-ui

Test results: Both build directories passed four batch tests and six cache tests in debug and
release with Rust 1.95.0. The release probe uses ThinLTO, overflow
checks, saved objects and native static RocksDB and Snappy archives.
The Linux dependency selection works offline. An initial unfiltered
metadata query also requested uncached r-efi 7.2.0 for another target.

Proof of change: The [verifier](verify_batches.py) decodes 35 complete
FDEs and rejects 149 changes to branches, calls, widths and counters,
plus entry damage in each of the seven comparisons. Independent
MessagePack fixtures and a BLAKE3 XOF lane sum agree for three rows
per prefix (276, 121 and 252 input bytes). A later live Es write leaves
the snapshot hashes unchanged. The 22,078-byte sidecar round trips.
The tests cover aliases, defaults, duplicate fields, empty and truncated
code, delegation markers, width and endianness, prefix exit and I/O
errors. A preliminary fixture path containing "checkpoint" tripped
the database ownership guard. The isolated hash115- directory avoids
that reserved name.

Runtime logs: [Offline builds, probes and raw comparisons](validation.txt).
Only the independent reconstruction ran. No captured executable or
chain data was used.

From the repository root with dependencies cached, run

```sh
set -e
p=research/work-items/RE-009-node115-checkpoint-hash-batches
bash "$p/check.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
