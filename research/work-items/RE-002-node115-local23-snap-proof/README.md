# RE-002 #3929 · Snappy length rejection at the RocksDB block reader

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Assigned baseline `6eb6ea6214946a22d170e4ce03ab2704089e45fe`. Read-only checkout observed at
`2dcdda41af4ee4f4c55ef76c163a98081b025f36`. No changes to the database source or linked RocksDB packet between those revisions.

**A six-byte encoding of length one separates the readers.** With payload
`81 80 80 80 80 00 00 41`, the independent SST reader returns the single byte
`41`. The native length check rejects the fifth byte before reaching allocation.
The prior snappy-sizing packet followed the successful allocation path.
The prior SST reader packet tested ordinary reference blocks. This check binds
the selector and failure path and isolates a difference in header acceptance.

## Static evidence

Addresses are ELF VAs. The replay compares the complete caller at 0x616c010
against the placed format.o UncompressBlockData range from
`RE-002-node115-rocksdb-snappy-source-link/linked-comparison.json` and the
callee at 0x620b5a0 against the vendor census source body identified by
`node115-vendor-620b5a0` in dep-native-libraries-01.json. Both sides are hashed
independently and compared without masks. These are existing C++ build matches.
The new evidence concerns their behavior together.

* Under SysV AMD64, RSI is saved in R13, RDX and RCX in stack slots
  -0x100 and -0xf0, R9D in -0xf8 relative to RBP. At 0x616c09d an unsigned
  comparison of that last field with one selects between two dispatch paths.
  Each bounds AL from [R13+0x10] by 0x40, sign extends a table dword and adds
  the table base. Only index 1 of each 65-cell table enters 0x616c3e8.
  There RDI and RSI receive the saved data and size, RDX points to a zeroed
  eight-byte stack slot at -0xd0.
* The call at 0x616c412 targets snappy::GetUncompressedLength.
  Five unsigned end checks lead to 0x620b658 (false, no store).
  The first four groups use seven bits each at shifts 0, 7, 14 and 21.
  At 0x620b63e EAX is cleared. The unsigned compare at 0x620b640 and JA
  return directly at 0x620b65a for any fifth byte above 15. Otherwise the
  final group shifts by 28. Success at 0x620b64a zero extends ESI, writes
  a qword and returns true. The Python model transcribes these instructions
  for valid nonwrapping input spans. It never executes captured code.
* False AL falls through 0x616c419. Assuming the selector remains 1
  (the callee only stores to the separate stack output on success),
  comparing it with 7 branches to 0x616cf99, skips JA and comparing it
  with 6 takes JNE to 0x616c33b. This path supplies ESI=2 and a 35-byte
  diagnostic at 0x95ab50 to the call at 0x616c39b. The log prints the text.
  A one-bit change in either dispatch cell fails the destination check.
  Changing the modeled fifth-byte bound from 15 to 14 loses the maximum
  valid fifth group in a sweep over 256 possible final bytes.

## Independent Rust check

`src/node115-db/Cargo.toml` pins BSD-3-Clause snap 1.1.1 locally.
In its vendor directory, src/decompress.rs uses src/varint.rs read_varu64
and checks the decoded size. Extra zero groups can leave that size unchanged.
The probe calls both raw decompress_len and the real block_reader/block_contents.rs
read_block_contents with a code-1 trailer, dummy checksum and one-byte limit.
Empty input passes Rust sizing but fails decoding. The six-byte example
passes both. No checksum validity, native success beyond sizing, runtime
reachability, original Cargo graph or node-wide absence of Rust snap is inferred.
This consumer is accounted for by native Snappy. The independent reader still
differs on the demonstrated input. No implementation or gate changes.

## Replay

Use Python 3 with pyelftools and an installed native Rust 1.95.0 toolchain
with Cargo and rustup. The frozen offline build uses one job and temporary
output under work/. Only the independently compiled probe runs.

```sh
D=research/work-items/RE-002-node115-local23-snap-proof
python3 -B "$D/verify.py" >work/recheck
diff -u "$D/offline.log" work/recheck
(cd "$D" && shasum -a 256 -c MANIFEST.sha256)
cargo +1.95.0 test --offline --frozen -j1 --target-dir work/test --manifest-path src/node115-db/Cargo.toml --test sst_snappy_block_reader
```

On macOS arm64 the eight cases passed and the existing SST suite passed
3/3. Cargo reported existing shlex warnings on stderr. The replay used a
temporary repository layout under work/ with read-only inputs from the checkout.
