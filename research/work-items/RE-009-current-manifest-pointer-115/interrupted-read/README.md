# RE-009 #3910 · Interrupted MANIFEST reads

Storage, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial base e1f94a8595da64f6a3bf0825cae0a3803d403eec, rechecked on
18d206ba1ed39861f970b5aa1d5939ac00741b82 with unchanged storage inputs.
Names follow the RocksDB dependency windows and vendored librocksdb-sys
0.11.0+8.1.1 (env/io_posix.cc, file/sequence_file_reader.cc, file/file_util.cc).

## Static observations

[Selected ELF VAs](target.txt) extend the [MANIFEST copy trace](../checkpoint-copy/README.md).
The script checks six FDE extents and raw hashes against the native catalogue.
Text file offsets are VA minus 0x1000. No byte masks. Nearest-symbol noise is removed.

* CopyFile calls slot +0xa8 at 0x603afaf. On the POSIX table at 0x64d02e0
  this resolves to 0x6000c60. The fdopen path calls 0x6021640, which installs
  0x64d0e60. SequentialFileReader::Read (call at 0x603b843) dispatches
  through +0x10 at 0x6049023/0x6049093 on the buffered path without tracing.
  Relocation 0x64d0e70 selects 0x60184b0.
* Only zero bytes from fread_unlocked with ferror set and errno 4 branch
  from 0x601852f back to clearerr and the same request. A positive count
  skips the retry. Short counts check feof. EOF clears stream state,
  otherwise 0x60185ef calls IOError. CopyFile checks status before append,
  rejects empty success with remaining bytes and subtracts actual progress.

## Offline controls

From repository root after make index fde-index, GNU binutils 2.42,
cargo 1.97.1 (c980f4866), rustc 1.97.1 (8bab26f4f), default test profile.

```bash
bash research/work-items/RE-009-current-manifest-pointer-115/interrupted-read/target.sh
mkdir -p work/re3910/tmp
export CARGO_TARGET_DIR=$PWD/work/re3910/target TMPDIR=$PWD/work/re3910/tmp
args=(cargo +stable test --locked --offline --manifest-path src/node115-db/Cargo.toml --lib --test checkpoint_current --test checkpoint_transfer)
"${args[@]}" rocks_db::current::tests
"${args[@]}"
```

[Before](before.txt) retains the extracted private loop and tests in
src/node115-db/src/rocks_db/current.rs with the original
`let count = input.read(&mut buffer[..limit])?;` in place of the retry match.
It fails on errno 4. [After](after.txt) passes both scripts including
repeated interruption after two bytes, unchanged request sizes, exact prefix
and terminal EIO. Focused logs start at the test runner. [Suite](suite.txt)
passes 21/21 including premature EOF before CURRENT.

Rust Read reports interruption without progress. It cannot report a partial
count and a simultaneous stdio error. Successful short chunks model accepted
slices only. Direct I/O, runtime dispatch, sync and binary equivalence remain
unverified. No captured execution or gate change. Next check the buffered
writer's error propagation before CURRENT.
