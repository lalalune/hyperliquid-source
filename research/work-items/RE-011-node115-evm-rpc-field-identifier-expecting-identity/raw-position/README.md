# RE-011 #3922 · zero-line ownership in RawValue diagnostics

evm-rpc on Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ecf5d2a260d7a9cd90c093800d066e3908c44a8a. Independent MIT Rust. Changes limited to raw_type.rs, raw_custom.rs and raw_position.rs under the field identifier component and this packet.

## Reproduce

From repository root with tools in offline.log, Python 3 and the offline cache for raw-type/Cargo.lock. Only rebuilt Rust executed. Use the base source tree for historical byte logs in sibling packets. No prior manifest pins these source files. New source digests in offline.log.

```sh
p=research/work-items/RE-011-node115-evm-rpc-field-identifier-expecting-identity
d="$p/raw-position"
python3 "$d/check.py" >work/poscheck && cmp work/poscheck "$d/offline.log"
tail -2 work/poscheck | cmp - "$d/bodies.jsonl"
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 "$p/raw-custom/replay.py" >work/replay-raw-custom.out
python3 "$p/raw-type/check.py" >work/replay-raw-type.out
python3 "$p/raw-owned/check.py" >work/replay-raw-owned.out
cargo test --offline --locked --manifest-path src/node115-evm-rpc-field-identifier-expecting/Cargo.toml
python3 -m unittest discover -s tests -p test_evm_rpc_field_identifier_expecting_identity_115.py
make verify catalogue-check
```

## Evidence

Change types: non-ui

Proof of change: previous conversion assigned line and column into the existing Box. Both invalid type and numeric calls return through 0x170099b to repair at 0x17009a1. The marker caller repeats it at 0x17078fb. The new conversion runs both checks. A zero line moves the tag and owned string into a fresh record. The second check preserves an already located record.

Runtime logs: offline.log includes selected caller blocks and complete repair, reader adapter and constructor FDEs. ELF text file offset equals VA minus 4096. At 0x173ed67 a nonzero +24 skips replacement. Otherwise 0x17009c0 reads the cursor, calls 0x5c56920 and tail jumps through 0x64e0b08. At 0x5c54800 the first 24 bytes are staged with coordinates at +24 and +32. A 40-byte allocation precedes return. At 0x173ed86 and on unwind at 0x173eda7 the old pointer, 40 and zero reach 0x635de30. Sized release inferred from this ordering and arguments. Allocation failure and unwind edges checked statically only. See raw-marker for the prefix coordinate analysis. The Rust adapter consumes coordinates already computed by the detailed parser.

## Implementation and comparison

Test results: probe.rs at opt 0 and 3 checked 972 inputs each. Old branch preserved all allocations. New branch replaced 324, retained 648, preserved the text pointer and kept the result through a second repair. Covers empty and UTF-8 text, zero and maximum coordinates, numeric and container tokens, LF and CRLF. Four mutations of guard field, immediate, condition and destination rejected. Two fresh ThinLTO builds each passed the 77,490 buffered cases and produced identical symbol records. tests.log extracts prior replay and validation results including 40 Rust tests, three Python tests, passing verify and the shared README catalogue failure on base.

## Results and limitations

initial.log retains the first full-record transfer experiment. mutating.log records the variant overwriting both coordinates before boxing. Final 24-byte payload projection still stages a copy and uses free. The target passes the old record pointer through the reader and uses a sized release. Full section hex, offsets, hashes and sizes in bodies.jsonl. Repair 99 vs 85 and constructor 114 vs 121 bytes. No aligned credit, masks, new registrations or gate. Foundation already covers both. Next investigate the borrowed reader context and payload move ABI at 0x17009c0 without assuming allocator equivalence.
