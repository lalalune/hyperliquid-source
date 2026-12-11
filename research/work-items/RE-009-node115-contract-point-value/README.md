# Persisted contract point reads on release 115

HL115-035 / RE-009. Linux x86-64 node #115 ELF, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. All addresses are ELF virtual addresses. Source base `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`. The [keyspace study](../RE-011-evm-db-checkpoint-hashes-115/README.md) binds selector 27 to Ec. [Code object preparation](../RE-011-code-object-prep-115/README.md) describes host +0x928 using an opaque lookup; #8002 starts with an already materialized object and hashes its logical prefix. Here the question is what a persisted lookup reads and how an ordinary binary value becomes that original code.

0x3d48830 sends the caller's prefix and unmodified 32-byte key through 0x3d47ec0, appends an empty suffix and reads using the handle at owner +0x40. The success/miss branches and pinned-value accessor pass the actual value pointer and length to 0x3d484f0, or return tag 5 with a null pointer. The no-column-family read ABI, vtable call for the default family, status-1 miss and pinned slice pointer/length access agree with the public RocksDB 8.1.1 C `rocksdb_get_pinned` / `rocksdb_pinnableslice_value` implementation (db/c.cc, librocksdb-sys 0.11.0+8.1.1 archive SHA-256 `d3386f101bcb4bd252d8e9d2fb41ec3b0862a15a62b478c355b2982efa469e3e`). The reconstructed store already exposes a named EvmStateContracts column. The point-read call selects the default column family and uses the prefix in the key itself.

The decoder adapter seeds its input cursor, calls 0x3916520, and immediately returns its tag-9 object on success. There is no cursor-exhaustion test on this path. Three entries of the ELF jump table choose bin8/16/32 lengths. Two- and four-byte lengths are big-endian. A short buffer takes an error arm; a successful binary read copies the advertised slice. The code-object builder distinguishes empty, ordinary legacy input and the EF 01 prefix. With that prefix it first requires exactly 23 bytes, then a zero version byte; the last 20 bytes are the designator payload. Its success preserves the 23 original bytes. The general branch hands its raw bytes to a separate legacy analysis helper and records the original length. The API returns borrowed original bytes and this classification. Other MessagePack markers are reported as outside its supported input family, and no EVM instructions are executed.

## Reproduce offline

Use Capstone 5.0.7, Python MessagePack 1.1.2 and the pinned authenticated artifact. From repository root:

```sh
python3 -B research/work-items/RE-009-node115-contract-point-value/verify.py
python3 -B research/work-items/RE-009-node115-contract-point-value/check_reference.py
cargo test --locked --offline --manifest-path src/node115-db/Cargo.toml --test contract_value
```

To regenerate [the complete point-read transcript](expected.txt), compile `reference.cc` against the public RocksDB 8.1.1 library. For example, with that version installed and discoverable by pkg-config:

```sh
p=research/work-items/RE-009-node115-contract-point-value
c++ -std=c++17 "$p/reference.cc" $(pkg-config --cflags --libs rocksdb) -o /tmp/hl115-contract-point-reference
/tmp/hl115-contract-point-reference | diff - "$p/expected.txt"
```

The C probe creates a private temporary database, writes synthetic keys, closes/reopens read-only, and performs five pinned key reads. The Rust test imports these actual key/value results into the existing persistent fixture backend, reopens it and checks the typed values, missing key and wrong-column decoy. It also checks length precedence, a short body, a one-byte legacy prefix, and trailing data. The [offline log](offline-log.txt) records commands and outcomes. This is an ordinary read-only projection of binary-family values, with a separate upstream reference database. Other native visitor forms, native allocator and error ownership, opcode analysis, execution, and authentic network state are outside this boundary.
