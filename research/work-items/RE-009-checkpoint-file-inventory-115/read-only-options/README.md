# RE-009 #3910 • Which OPTIONS file enters a read-only checkpoint?

Storage, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The baseline at `3c6247f897a87e8b44e247e16845c11f529dedf7` rejected
`OPTIONS-12.bak` and lacked a read-only selection step. The storage sources
were unchanged through `32ae9717e374e514260bffa208c1795574742026`.

## Static evidence

[Selected instructions and relocations](target.txt) use ELF VAs. All 12
selected dependency ranges match the indexed FDE extents and retained
public builds byte for byte without masks. Names and field interpretations
follow the vendored librocksdb-sys 0.11.0+8.1.1 sources in `rocksdb/db/db_impl/`
(`db_impl_readonly.cc:285`, `db_impl_open.cc:677–715`), `db/db_filesnapshot.cc:314–369`,
`file/filename.cc:226–233,326–340` and `util/string_util.cc` at the revisions above.

* The read-only constructor installs 0x64cb0e0. At 0x5e72679 the opener
  passes 1 in ecx and calls slot +0x4a8, relocated to Recover at 0x5e6bb10.
  The flag saved at rbp-0x38c gates this path at 0x5e6d643.
* The parser uses the prefix and suffix initialized at 0x6042b26 and
  0x6042b4a. A final `.dbtmp` sets r14b before decimal conversion.
  At 0x61d0e63 a non-digit ends a successful nonempty run. The limit is
  0x1999999999999999 with final digit at most 5. At 0x603f47d–0x603f48d
  the suffix flag selects type 5 (temporary) or 9 (OPTIONS) without
  requiring an empty remainder. This explains the baseline failure.
* After a successful listing, 0x5e6d87c filters type 9 and 0x5e6d896
  takes the unsigned maximum. Zero bypasses the size probe. For a positive
  number 0x5e6d916 rebuilds the path via 0x603e9c0 and 0x603e810
  (`%s%06lu`). The call at 0x5e6d92f uses slot +0x128, which resolves to
  CompositeEnv::GetFileSize for the PosixEnv address point 0x64cea10.
  Status moves at 0x5e6d93c and 0x5e6c8ef carry failure back to the opener
  without a second selection. Thus even an alias can select a missing basename.
* GetLiveFilesStorageInfo reads the same +0xf0/+0xf8 number and size
  fields at 0x5dd1ae7 and 0x5dd1af3. Its 0x5dd1df8 branch admits a nonzero
  number, including a zero-byte file, and 0x5dd2859–0x5dd2867 records type 9.

## Offline checks

Run from the repository root after `make index fde-index`. GNU binutils 2.42,
Python 3.12.3, cargo 1.97.1 (c980f4866), rustc 1.97.1 (8bab26f4f).

```sh
p=research/work-items/RE-009-checkpoint-file-inventory-115/read-only-options
bash "$p/target.sh" | diff -u "$p/target.txt" -
export CARGO_TARGET_DIR="$PWD/work/re009/target"
cargo +stable test --locked --offline --manifest-path src/node115-db/Cargo.toml --test checkpoint_file_inventory --test checkpoint_options_layout --test checkpoint_transfer --test current_manifest_pointer
```

[Before](before.txt) ran just `--test checkpoint_file_inventory` with only
the new decimal-prefix test appended to the base test file (3 passed, 1 failed,
exit 101). [After](after.txt) retains the same assertion and adds unsigned
maximum, overflow, temporary, zero, empty and missing canonical file controls
(16 passed, exit 0). Logs start at the test runners.

`src/node115-db/src/rocks_db/file_inventory.rs` projects successful listings
of UTF-8 names and a caller-supplied size lookup. The result omits internal
writes on error. No captured execution, runtime environment selection,
read-write open, Rust binary comparison or progress gate is claimed.
Next trace which first-party callers use the read-only open during restore.
