# Signer addresses of each chain

- Component: foundation; dependencies: none. Issue: #3906.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** The complete function `0x14cd400..0x14cdb33` (1,843 bytes) equals a function that rustc 1.95.0 emits for the harness in this
packet: equal length, 1,749 bytes equal without masking, 108 bytes in 27 relocation fields, and no difference outside those fields. The unwind
program and the 104-byte exception table are equal too. The stored body keeps the compiler's own zero fields; no target byte is written into it.

Observed:

- The argument is one byte with four values and the result is a `BTreeSet` of 20-byte keys. The panic location is `base/src/chain_ext.rs:39:25`
  with the message "non-testing local chain", for value 0. Value 1 gives two addresses, value 2 gives two and value 3 gives four.
- The addresses are immediates and read-only data of the function. They are inserted in the order in which the source lists them, which is not
  sorted for value 3. A sorted bulk build is not used.
- Each arm has an unwind path of its own that drops the set, so each arm builds its own set. One set shared by the three arms gives 1,783 bytes.
- The caller `0x1506e40` checks the first signature of an upload
  ([registered](../RE-012-i3912-upload-signer-quorum/)). It takes the result as the set of accepted signers.

Inferred: the names. The order of the chain values (Local, Sandbox, Testnet, Mainnet) is that of
[global-constants](../../../src/global-constants/src/chain.rs). The arm of value 0 starts at column 9 and its `panic!` at column 25, which fits
`Chain::Local => panic!(..)`.

Harness: crate `base` holds the function, `main` only keeps it alive. `collect` is a second user of the insertion, so that this stays a
function of its own as in the node. `jem` is an allocator with the call shape of tikv-jemallocator. 16 codegen units; with one unit the function is
inlined into its caller. That says nothing about the build of the node.

The operands of the node are only read to resolve the fields: [records.json](records.json) lists every field with its address. Panics, the tree
insertion `0x156d9b0` and the constants agree in content. The drop of the set is `0x15427e0` in the node (139 bytes, registered) and is
compiled with its helpers inlined here (845 bytes), so its identity rests on its place in the caller.

## Reproduce

From the repository root with rustc 1.95.0 and its Linux x86-64 target:

```sh
python3 -B research/work-items/RE-001-node115-chain-signer-sets/verify.py --rebuild --controls
python3 -B tools/run_tests.py --only tests/test_chain_signer_sets_115.py
```

`verify.py` without options replays the stored body. [offline.log](offline.log) is the output of the first command.
