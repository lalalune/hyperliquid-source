# RE-001 #3929 · Mempool JSON array visitor

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base ba7c4626f7. EVM allocation, vendored-crates dependency. Partial static
comparison for one S3 extent with empty attribution. No gate change.

## Reproduce

From the checkout root with rustc 1.95.0, Python 3, pyelftools and Capstone:

```sh
p=research/work-items/RE-001-node115-mempool-json-visitor
python3 -B "$p/census.py" > work/mempool-json.log
diff -u "$p/offline.log" work/mempool-json.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

The replay builds four dependencies offline using the
RE-002-node115-evm-wire-encoders locked harness. It separately builds bytes 1.11.1 for the
payload representative, then compiles probe.rs with root.rs with 16 units
and ThinLTO. A no-op linker retains objects. No probe or node execution.
census.json pins inputs and build options and records the actual symbol,
raw differences, operand destinations, FDE, exception table, callers and
matching shapes. bodies.bin is the compiler section. To regenerate use
--generate --register and run make catalogue.

## Observations

The empty-attribution S3 FDE [0x2686d00,0x2686efd) is reached from 0x1e2a580
at 0x1e2a642. Its sequence reader at 0x1dc6b60 calls 0x1dbe700 twice,
then checks for two elements. The first is read by 0x1e3e040 calling
0x26f99a0 on string data. On success 0x1dc6ec9 stores the first four
bytes and 0x1dc6ed0 another eight. The second goes through 0x1f5d640
and a separate conversion. The signed value starts at +16. The grow
slot resolves to 0x43bd240 with alignment 16 and stride 352. Error
cleanup advances to +16 at 0x2686e10 and calls 0x23001a0. A growth
failure instead drops the whole tuple via 0x26b5d10.

The Mempool address_to_txs type in RE-011-alt-evm-decoders/harness/l/src/node.rs
suggests (Time, TransactionSigned). probe.rs adapts its signed
envelope and RE-002-node115-evm-wire-encoders wire.rs. It retains
`Vec<TransactionSigned>` drop glue separately. Without that root the
509-byte visitor has seven non-field differences and uses the tuple
drop in the loop. With it, 455/509 raw bytes and 453/453 bytes outside
14 RELA fields agree. The two builds have identical probe objects. The replay rejects changes
to every unmasked byte and checks all 14 PC32, PLT32 or GOTPCREL operand
destinations independently (four bytes each, addend -4). Truncation and
LSDA and CFI damage are rejected. CFI comparison excludes addresses and
terminal zero padding.
The shape at 0x38afc60 calls other readers and cleanup helpers and gets
no credit.

The compiler instantiated serde_core VecVisitor::visit_seq with serde_json
SliceRead. This does not distinguish SliceRead from a StrRead instance
with identical code. The tuple identification is an inference. The Time carrier supplies
layout only, and the probe simplifies quantity, access list and input
decoding and leaves the hash cache empty. It makes no claim for actual
transaction conversion, the deserializer helpers or node behavior.
Next compare the conversion called at 0x1dc6d29 independently.
