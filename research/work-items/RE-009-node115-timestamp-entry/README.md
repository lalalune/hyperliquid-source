# RE-009 · #3923 / #11359 / #11364 · Timestamp visitor entry

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This is a static comparison and an independently compiled Rust probe.

## Entry and output

The complete FDE spans 0x141b1e0..0x141b3a3. All twelve descriptor
references retained by RE-009-node115-abci-low-root-timestamp have size
12, alignment 4 and visitor 0x3d5e950. Its jump slot 0x64df5a0 resolves
to this function. The non-leaf branch returns before the timestamp read.
The leaf path loads eight bytes at +0 and shifts a copy right by 32.
The low signed word supplies year and ordinal. The upper word supplies
seconds since midnight. The +8 word supplies nanoseconds.

The first probe compiled to 446 bytes with two four-byte loads. Its
420-byte suffix, initial failure, descriptor checks and raw results remain
in the earlier packet. A suffix and its enclosing FDE overlapped in
the ABCI function inventory. The replacement registers the complete FDE
once. No inventory exclusion or new relocation mask was needed.

The Rust probe groups the first two words using a little-endian read. It
extracts the ordinal from bits 4 through 12 and shifts nonpositive years
by whole 400-year cycles. Day arithmetic fits i32 across all signed
19-bit years. Conversion to seconds uses i64. The writes remain separate
little-endian fields of 8 and 4 bytes. This structure models the observed
layout. It does not establish an original source type or validate the
calendar. Only the separately compiled tests construct chrono values.

## Verification

Run the following from the repository root with Linux rustc 1.95.0,
Capstone and pyelftools. All Cargo dependencies are local paths.

```sh
p=research/work-items/RE-009-node115-timestamp-entry
cargo +1.95.0 test --locked --offline --release --manifest-path "$p/Cargo.toml" --target-dir work/timestamp-test
python3 "$p/verify.py"
python3 tools/run_tests.py --only test_abci_low_root_timestamp_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The two builds use separate empty Cargo homes and target directories.
The comparison verifies the linked symbol and FDE length on both sides,
decodes all 15 displacement fields and checks their destinations with
the root-writer verifier. The 432-byte cold fallback is supporting
evidence only. The check compares all 391 fixed bytes and flips each
one independently. The additional 33 controls cover opcode, length,
relocation type and the two sides of every binding. Three more mutate
the CIE, call-frame program and exception table separately.

The normalized CIE and call-frame program are each 32 bytes, and the
LSDA is 53 bytes. The reader compares range, CIE with personality pointer
blanked, call-frame program, resolved personality, LSDA and type names.
These comparisons leave addresses and shared callee identity open.

Rust checks cover one full Gregorian cycle spanning year zero, signed
years at both packed limits, 1,920 raw field combinations including
invalid ordinals, the branch case and ten capacities for each of four
reference timestamps. No captured binary runs. State synchronization,
complete root fixtures and full component identity remain open.
