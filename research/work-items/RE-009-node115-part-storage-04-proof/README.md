# RE-009 #3910 · BlockHandle string bytes

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested during development at `9878560a2cbe8d5243df253037a08aae046fe9cd`
and rechecked on the submitted tree. The RE-001-block-handle-codec-115 census left the caller at 0x6167f50 open.
The crate's sole library unit uses core and alloc with no Cargo dependencies.
Existing target_vectors and adversarial_115 cover varints, cursor commits and
failed handles. New string_bytes_115 covers the caller's two output modes.

## Observations

[Offline output](offline.txt) records raw range hashes, selected instructions
and the comparison. The verifier reads signed PC-relative starts and ranges
from four .eh_frame records, decodes each entire range and checks jump
destinations against instruction boundaries with two explicit cold exits.
Names follow the existing GCC 13 RocksDB catalogue entries.

* 0x6167f96 calls 0x6167d00 on an empty temporary. The latter loads fields
  at +0 and +8, shifts each down seven bits until <=127, sets bit 7 on
  intermediate bytes and appends the resulting span at 0x6167d8d.
* 0x6167fa5 tests the saved low flag byte. Zero takes 0x6168000.
  0x6168007 compares the data pointer with the local buffer. The external
  path transfers the pointer, the inline path copies length+1 bytes,
  and both store the original length at 0x6168018.
* Otherwise 0x6167fbe passes the pointer/length pair and flag 1 to
  0x61c7e30. This branch doubles the reserve request. Loop entry
  0x61c7ee7 loads a byte, calls 0x61c7da0 on its upper nibble, stores
  the digit at 0x61c7e92, calls the same helper on the lower nibble
  and stores at 0x61c7ecd. The unsigned <=9 selection adds 48 or 55.

## Interpretation and limits

The result represents wire bytes, including zeros, or two uppercase ASCII
digits per byte. Neither length includes the C++ terminator. The Rust API
returns bytes because the raw result can be invalid UTF-8. The static model
uses decoded shift, flag, nibble and digit operands with independently
written grouping arithmetic. Control flow and string semantics were read
manually. The probe exercises lengths 2 through 20 including 15/16 and
all byte values. Changing the digit LEA displacement from 0x37 to 0x57
in memory must fail the alphabet check. No captured code runs.
This proves bounded output behavior only. Allocation, exceptions, cleanup,
ABI and compiler identity remain outside scope. All four ranges already
have vendor comparisons. No new identity registration or gate is proposed.

## Replay from repository root

Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, Rust 1.95.0.

```sh
p=research/work-items/RE-009-node115-part-storage-04-proof
s=src/node115-block-handle-codec
make doctor
make verify
python3 "$p/verify.py" >work/storage04.replay
diff -u "$p/offline.txt" work/storage04.replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --locked --offline -j2 --manifest-path "$s/Cargo.toml"
cargo +1.95.0 clippy --locked --offline -j2 --manifest-path "$s/Cargo.toml" --all-targets -- -D warnings
python3 tests/test_block_handle_codec_115.py
rustfmt +1.95.0 --edition 2021 --check "$s/src/lib.rs" "$s/tests/string_bytes_115.rs" "$p/probe.rs"
```

Nine integration tests and 15,090 Python checks passed. Separate
`cargo +1.95.0 fmt --manifest-path src/node115-block-handle-codec/Cargo.toml -- --check`
reports pre-existing import order and array wrapping in unchanged
adversarial_115.rs. Changed Rust files pass the scoped check.
