# RE-009 #3910 · Do archive index write errors stop block submission?

A reported RocksDB write error did **not** stop the next submission in
the tested #115 archive path. On a three-transaction event, every one
of the 32 subsets of five failed writes still produced five write attempts.
That includes failure of both the height index and all three transaction
index writes before the block. This is an observation about control flow
at a simulated C API boundary. It does not establish which writes reached disk.

Component `storage`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `979e2fa219541d989738686f494d3d5c00d0d557`. All addresses
are ELF virtual addresses, with exclusive ends.

## Evidence

[Archive forwarding](../RE-009-i3910-archive-forward/README.md) established
the order of the three table calls. [The pending-tree study](../RE-009-node115-i3910-b/README.md)
checked selected branches. Here the shared offline interpreter follows the
forwarder, both index stores, block store and common write function together
under controlled success and failure returns. [records.json](records.json)
keeps the FDE bounds and body digests, raw reached call instructions and
destinations, all submitted key and value bytes, and event traces.
[verify.log](verify.log) records the outcome.

| Forwarder call | Store extent | Key | Value at batch put | Call to 0x58287c0 |
| --- | --- | --- | --- | --- |
| 0x5b57909 | 0x57c49f0..0x57c5120 | En + 32 bytes at event +777 | MessagePack unsigned height | 0x57c4fc2 |
| 0x5b57973 | 0x57c5120..0x57c58cf | Et + cached 32-byte transaction hash | MessagePack array [height, index] | 0x57c573d |
| 0x5b579af | 0x5828a30..0x5828f7b | Eb + 8-byte big-endian height | Explicit block-encoder fixture | 0x5828e9a |

Both RELATIVE tables at 0x6479df0 and 0x64b1038 give Et, En and Eb for
kinds 21, 22 and 23. The 336-byte transaction rows cycle through tags 0
to 4. The signed relative table at 0x93c73c selects cached hash offsets
232, 248, 264, 296 and 280 respectively. The accessor at 0x5adfc70
returns each of these addresses with a zero initialization-state word
immediately following the hash. The zero-based index comes from the
forwarder loop. The block key uses bswap at 0x57c491c. The serializer
passed to the block fixture selects named mode.

Each store creates its own batch. The observed call at 0x5828802 uses
slot 0x64e6f78, resolving to 0x5d34410. Its fourth argument points to
an initially null error pointer. Given a non-null error, the code checks
its C string length, converts it through 0x141ca00, and frees the C
allocation at 0x58288a6. The batch and options are destroyed at
0x58288be and 0x58288c7. Each caller frees a positive-capacity Rust
error string at 0x57c4fd8, 0x57c5753 or 0x5828eb0 before continuing.
An empty C error still gets freed. Invalid UTF-8 in the tested message
becomes the replacement character. No retry or rollback occurred in
these traces. A failed final submission still reaches row release.

## Implementation and comparison

[reference.rs](reference.rs) is a standalone projection of ordered writes,
including compact unsigned encodings and the two-element array. It needs
only the Rust standard library. The model emits each attempted write
and accepts independent failures. [verify.py](verify.py) compares the
actual boundary bytes and separately checks the order of C calls,
allocations, sized frees, error conversion and row release.

- 119 events produced 838 attempted writes. All agreed with Rust. Eleven
  height values exercise the compact integer transitions through u64::MAX
  with zero and five transactions. Another event uses 257 transactions
  to cover indices 127, 128, 255 and 256.
- The remaining 96 events use three transactions, 32 failure subsets
  and three message forms (empty, ASCII and invalid UTF-8). In all,
  240 injected C errors took the expected cleanup path.
- Eight direct controls use the two hash writers. A null payload reaches
  write with an empty batch. With an occupied one-key leaf, tag 0
  destroys a populated batch without submitting. Tags 1 and 2 submit
  and leave the seeded count unchanged. These synthetic inputs do not
  establish that normal construction enables tracking.
- Five in-memory mutations return normally and change the trace or bytes.
  They shift the block hash or first transaction hash, replace the index
  with the height, omit the block key byte swap or skip error handling.
  The first control run rejected an incorrect patch address at 0x5b57960.
  The index store begins at 0x5b57963 and its ModRM byte is 0x5b57965.
  The final comparator verifies the original bytes before each mutation.

The interpreter reached 1,748 distinct instruction addresses in 24 FDEs.
It covered 249/412 and 253/443 decoded instructions of the two index
stores, 134/318 of the block store and 76/100 of the common write.
The hook for 0x5af60d0 checks the copied 992-byte row and supplies the
literal fixture bytes. It does not serialize a block. Row destruction,
time, allocator, libc and RocksDB are also hooks. The row is synthetic,
with cached hashes, disabled rolling writers and disabled tracking on
the forwarder path. No captured executable or native database runs.

## Inventory comparison

[inventory.py](inventory.py) joins the 176 [historic candidates](../RE-009-node115-storage-mapped-inventory/inventory.tsv)
to aligned #115 windows by exact start and end, checking FDE bounds and
registered target-body hashes. See [inventory.tsv](inventory.tsv) and
[inventory.log](inventory.log). The table describes the pinned checkout,
not the revision quoted by the issue.

| Allocation | FDEs | Bytes |
| --- | ---: | ---: |
| First-party storage | 82 | 62,800 |
| Other first-party components | 65 | 41,797 |
| Dependencies | 9 | 3,684 |
| No exact aligned row | 20 | 19,676 |
| Total | 176 | 127,957 |

The unmatched list includes the two hash stores above and 0x2698000.
The block store is outside the historic inventory. The Tokio poll
at 0x2b2be60 is a dependency. The shared poll at 0x2a0acc0 belongs to
evm-rpc in this snapshot. The three checkpoint selectors and core open
have storage rows. Across the larger catalogue, the 125 aligned
first-party storage windows cover 94,988 bytes with 88,507 raw-equal
bytes. Of those windows 39 are raw-equal, 86 match only outside their
registered relocation fields and zero differ outside those fields.
The historical set mixes owners and misses later comparisons. It cannot
serve as the denominator for whole-component identity.

## Reproduce

Run from the repository root with this packet present. The inventory
requires the exact baseline above because new registrations change the
answer. The behavioral replay only consumes the authenticated node, the
packet files and the shared interpreter. The observed host was Darwin
25.6.0 arm64, Python 3.12.14, Capstone 5.0.7, rustc 1.95.0
(59807616e, LLVM 22.1.2). GNU objdump 2.47.20260726 was used for manual
cross-checks. Two fresh host builds gave identical observations.
Only the independent Rust model executes. The replay writes temporary
outputs under work and verifies retained records without rewriting them.

```sh
set -eu
p=research/work-items/RE-009-i3910-pair23-B-archive-submit
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
sh "$p/replay.sh" work/i3910-archive-submit
```

Initial capture used `--write` on both Python checks. Input hashes are
recorded in [inputs.sha256](inputs.sha256). The baseline catalogue digest
is pinned independently in the join. No new byte windows, normalization
masks or gate changes are requested. The missing writer rebuilds,
unwind and data identity, genuine block encoding, native durability,
recovery and authenticated fixtures remain open. The next comparison
should rebuild the complete height writer at 0x57c49f0, retaining the
empty-batch and ignored-error paths as controls.
