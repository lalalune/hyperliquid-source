# RE-015 node 115: data identity of the constants tables `0x4671d0` and `0x63f8788` (matches; data only)

Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Component: constants (issue 3909, identity gate, data item; issue 11363 data-window registration).
The node is read, never executed. Both tables are registered as non-.text data windows; the two code readers
were already registered by earlier packets and are not re-credited here. Registry metrics cover 1,896 raw-equal
file bytes, including 632 bytes in 79 eight-byte `R_X86_64_RELATIVE` fields and 632 non-relocation bytes in the
names table. Final pointer placement and the pointed-to strings remain separate objects, not extra byte credit.

## Question

RE-001-node115-constants-scope-census lists both tables as constants-owned with bytes not compared. Do the bytes
that rustc 1.95.0 emits from `src/global-constants` equal the node bytes?

## Build (harness/)

A copy of the RE-015-node115-constants-crate-identity link root (same toolchain, profile, vendored patches and lock),
with two added calls in main.rs: `global_constants::static_config::scheduled_factor()` and
`serde_json::from_str::<AwsName>`. verify.py finds each harness table through the code that reads it
(symbol table of the harness ELF, capstone RIP-relative `lea` operands), not by searching for node bytes.

## Observed (offline.log, records.json)

| Table | Node | Harness | Bytes | Result |
| --- | --- | --- | ---: | --- |
| scheduled-factor `f64` x 79 | `0x4671d0` (.rodata) | `0x13638`, read by `scheduled_factor` | 632 | 632/632 raw-equal (1.0 x 18, 5.0 x 61) |
| AwsName serde `VARIANTS`, 79 x `&str` | `0x63f8788` (.data.rel.ro) | `0xda8f0` and `0xdb988`, read by the two `__FieldVisitor::visit_str` copies | 1,264 | per copy: 79/79 RELATIVE pointer fields, 79/79 lengths, 79/79 pointed-to texts equal; 632/632 non-relocation bytes equal |

- Every pointer word is zero in the node file and is filled by an `R_X86_64_RELATIVE` record (79/79); the same holds in the harness.
- The node also holds a second, text-identical copy at `0x6410ce8` inside the CGU relro block; that copy is already
  accounted by RE-015-node115-constants-cgu-data-identity and is not counted again. The harness likewise emits two copies.

## Inferred

- `0x63f8788` is the `VARIANTS` slice that serde_derive generates for `AwsName` (only the AwsName visitors read it,
  in both images), emitted once per using CGU.
- The f64 values in the source (`AwsName::rodata_4671d0_f64`) were chosen from the node. What the build reproduces is
  the table itself: a const array indexed by discriminant, 79 entries, f64 encoding and no padding, in .rodata.

## Not covered

- Absolute placement of either table, and the string literals pointed to (their positions differ; only the texts are compared).
- The other open data items of the scope census (cst4/cst8 pool, CGU GOT slots, STATIC_CONFIG object) are not addressed.

## Reproduce

    cd research/work-items/RE-015-node115-constants-table-data-identity/harness && cargo +1.95.0 build --release --offline --locked
    python3 research/work-items/RE-015-node115-constants-table-data-identity/verify.py
    python3 -m unittest tests.test_constants_table_data_identity_115 -v

The unit test needs no build: it checks the committed harness tables (ours-f64.bin, ours-names-raw.bin) against the node.
