# RE-009 • Point and inclusive range reads in the block table

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Based on `043140db1f03cf49f10d462436a5f385ad28abb3`. This extends the
block-reader corruption boundary and EVM fee-history investigations.
The implementation is in `src/node115-db/src/block_reader/table.rs`,
exported by `block_reader.rs` and connected via `db_hub.rs`.

## Observations

* The point path from 0x2a191e0 reaches 0x2b3ddb0. Its descriptor at
  0x6449510 selects 0x2b2be60. At 0x2b2c05c the task loads a qword from
  rsp+0x48, passes it in RDX and calls 0x2698f40 at 0x2b2c078. RCX points to
  db/src/block_reader.rs at 29:26. The linear entry sequences of the point,
  key, prefix and concatenation routines do not consume RCX before the first
  call or register definition. The location alone gives no evidence of a
  panic on a missing key.
* The range path from 0x2a0acc0 reaches 0x2b3daa0. The descriptor at
  0x64494c0 selects 0x2b230d0, which calls 0x2698000. The point call at
  0x2698f67 and the endpoint calls at 0x2698086 and 0x269809c all select
  0x26990d0. It calls 0x2697f20 to concatenate the dynamic prefix with an
  empty segment. A byte swap and store at 0x26990fc encode the height as
  eight big-endian bytes. Both concatenations use 0x231fef0 with two vectors.
* The point read at 0x2a0d810 calls through 0x64e6f60. A pointer on the
  error-free path produces the leading words INT64_MIN and 1 with the pin
  at +16. A null pointer produces INT64_MIN and 0. The error path at
  0x2a0d9c2 stores the three vector words. NEG and JNO at the caller select
  the vector case. The missing pin, read error and decoder rejection converge
  on a first word of 2. The task takes the no-payload branch for 2 at
  0x2b2c085. This tag cannot distinguish these causes.
* The scan rejects inverted bounds and a present zero limit. Direction
  selects the seek and step slots. A prefix comparison and signed comparison
  with the far key retain equality at both endpoints. After stripping the
  prefix the scan skips incorrectly sized suffixes. It swaps an eight-byte
  suffix back to native order and calls the same decoder as the point path
  (0x26985d0). A rejected row continues without incrementing the count.
  The stride at 0x26983d3 is 0x3e8, consistent with a height and 0x3e0 bytes
  of in-memory data. The count advances at 0x26983f0 before the limit test.

## Reconstruction and limits

The offline table uses an ordered byte map, caller-supplied prefix and
decoder. The tests use synthetic namespaces. Wire encoding of the value,
the actual namespace instance, native iterator errors, task scheduling,
ownership of native pins and linked-image equivalence remain open.
The in-memory size does not establish a wire length.

The release fixture builds the same Rust table source in the executable
and compares its keys with those of the library API. The executable's
internal specialization supplies the ELF function extents. The verifier
follows its references to both concatenations and cleanup. It checks 14
target FDEs and their instruction coverage. Four comparisons retain target
bytes, source offsets into rebuilt.hex, field kinds, hashes and bindings in
records.json. Only four-byte PC32, PLT32 and GOTPCREL fields with addend
-4 are masked. A match of a caller leaves its callee identity separate.

| Target | Role | Source / target bytes | Raw equal | After relocations |
| --- | --- | --- | --- | --- |
| 0x26990d0 | Height key | 241 / 241 | 198 | Match |
| 0x2697f20 | Prefix | 227 / 224 | Unaligned | Excluded |
| 0x231fef0 | alloc concatenation | 392 / 392 | 356 | Match |
| 0x26a9b50 | core two-vector cleanup | 48 / 48 | 40 | Match |

Only the 241-byte key is a new first-party comparison. No milestone changes.

## Reproduce

```sh
set -e
w=research/work-items/RE-009-node115-block-table-keys
bash "$w/check.sh"
for flag in '' --release; do
  cargo +1.95.0 test --offline --locked $flag --manifest-path src/node115-db/Cargo.toml
done
(cd "$w" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: 31 DB tests per profile. Rust 1.95.0 ThinLTO with overflow
checks, GNU objdump 2.47 and Capstone 5.0.7 on Linux x86-64.

Proof of change: 70 prefix and height combinations, 77 rejected mutations
of target instructions and call operands, and a rejected entry mutation for
each aligned object. Tests exercise both directions, inclusive endpoints,
missing keys, malformed suffixes, decoder rejection and limit handling.

Runtime logs: [Offline tests and comparisons](validation.txt). Only independent
Rust fixtures and static tools ran.
