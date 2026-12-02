# Contract checkpoint elements and equal-code writes

RE-011 / HL115-036. The subject is the Linux x86-64 #115 ELF, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. All addresses are ELF virtual addresses. Source baseline is `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`. #2147 and the [materialized lane map](../RE-017-node115-materialized-lthash-lanes/README.md) identify the contract column and accumulator. The hash-element bytes and the condition for skipping a write were missing. #7990 and #7993 address storage and accounts.

## From a bytecode object to the accumulator

Both callers at 0x38c2c43 and 0x434d582 select subobject +0x908. The update at 0x3c28a90 looks up its 32-byte key. For the ordinary present result it checks each object's +0x50 length against its +0x40 backing length, compares the logical lengths, and calls the ELF-imported bcmp on the two +0x38 pointers if the lengths match. Byte equality goes to 0x3c28d24 and returns after releasing the old reference. This skips both the accumulator update and the store. A missing old object on the tag-5 path enters the addition at 0x3c28c34.

The common encoder at 0x3c29210 copies both key vectors verbatim, then copies exactly the logical prefix of the code buffer. A zero length produces an empty descriptor. It passes the 32-byte key and the variable-length code, in order, to the previously recovered descriptor join at 0x3d9e820. The element is the concatenation. Neither the backing length nor a wire length tag is hashed. For a changed old object, the update subtracts the old XOF at +0xf8, adds the new one, updates the saturating counters and reaches the store at 0x3c28d10. An independent row-processing path at 0x43d77f5 uses the same encoder and XOF, sets the element count to one and takes the byte count from the joined descriptor. These observations bind the reconstruction to the contract lane.

## Offline reproduction

On arm64 macOS, use Capstone 5.0.7 in x86-64 Intel mode, python-blake3 1.0.8, and Cargo. Run from the repository root:

```sh
python3 -B research/work-items/RE-011-node115-contract-checkpoint-code/verify.py
python3 -B research/work-items/RE-011-node115-contract-checkpoint-code/reference.py
cargo test --locked --offline --manifest-path src/node115-abci/Cargo.toml --test contract_lthash
```

See [captured output](offline-log.txt). The independent Python oracle generates complete 2,048-byte masks for an empty prefix and two differently sized prefixes sharing a backing. Rust compares every byte and both counters. A changed padding byte with deliberately inconsistent old counters distinguishes the early return from a subtract/add round trip. A logical length beyond the backing is rejected by the safe input constructor. The ELF is read only as data. This reconstruction covers materialized ordinary lookups and reports whether to store. The native map write, exceptional lookup variants and full checkpoint-root validation remain separate questions. An integration fixture could next compare the resulting contract lane with a checkpoint sidecar.
