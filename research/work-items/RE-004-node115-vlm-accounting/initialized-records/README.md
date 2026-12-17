# RE-004 #3913 fees | Initialized volume records

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base b65c6d7aac8a8ab5cbffeed25d86b78ca7a1c526. Static observations and independent Rust.

## Evidence

Change types: non-ui

Proof of change: The seeded-table-fold packet left initialized miss records external. The two .rela.dyn entries at ELF VAs 0x64fd958 and 0x64fda80 identify functions returning records through RDI and returning that address in RAX. src/node115-fees/src/vlm/defaults.rs now builds both records. Both constructors write zero to the two lanes consumed by the fold. Other fields remain opaque, including the nonzero perp qword at +104. No ownership semantics assumed.

Runtime logs: offline.log contains target and source hashes, full bodies in hex, object offsets and compiler versions. From repository root run

```sh
python3 research/work-items/RE-004-node115-vlm-accounting/initialized-records/replay.py
cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml
python3 -m unittest tests.test_fees_vlm_accounting_115 tests.test_fee_solvency_and_vlm_gates_115
```

Test results: tests.log records the component checks. Two independent rustc --edition 2024 -O --crate-type lib --emit=obj builds of defaults.rs agreed. Static decoding verifies identical return and store effects for all 80 spot and 116 perp initialized bytes. Both changed +8 immediates were detected. The target leaves perp bytes 116..120 unwritten. No captured execution.

## Controller candidates and limits

Of two complete FDEs, spot [0x3d25c00,0x3d25c32) is raw equal (50/50), perp [0x44e9f40,0x44e9f8d) is extent-mismatch (65 Rust vs 77 target, different store grouping). No masks, normalized matches, calls or code relocations. Propose these two comparisons for controller registration using offline.log and the reproducible object, subject to overlap review. No full gate, crate-wide identity or linked build claim. Next trace successful lazy dispatch through the vtables to the fold.
