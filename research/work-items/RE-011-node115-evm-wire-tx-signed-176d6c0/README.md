# RE-011 · evm From<TransactionSignedWire> for the alloy transaction envelope, node #115 0x176d6c0 (partial)

- Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- Function: 0x176d6c0..0x176ec94, 5,588 bytes, one FDE. No window is registered: the build is 193 bytes longer.
- Component evm (issue #3918). owners.tsv calls it lead sysroot:std by location; the callers say otherwise.
- The node binary was read as data and never executed.

Observations

- Reached only through GOT slot 0x64e22b8 (RELATIVE to 0x176d6c0), which the vector collect 0x176ef00
  calls for each 304-byte TransactionSignedWire (see RE-011-node115-evm-block-node-176cc20, which names
  the slot and models this function with a stand-in).
- The wire tag at +0 selects one of five arms through the jump table at 0x481548. Before the dispatch the
  function loads the fields that all arms share; the signature is at +0xe0.
- Each arm copies the fields into an alloy-consensus 2.1.1 transaction, builds Signed with an empty hash
  cell, forces the hash through OnceLock::initialize with the Signed::hash closure (instances 0x176d04d..
  0x176d2de) and then fills a second cell through the closure of Signed::new_unchecked. That pair is
  alloy's From<Signed<T>> for EthereumTxEnvelope (into_parts, then new_unchecked), instantiated per type.
- The EIP-7702 arm converts the authorization list with the direct call 0x176ed40 (already registered,
  RE-011-node115-evm-auth-list-node-176ed40). No other arm calls a converter.
- Cleanups call the drop glue of the five alloy transaction types and of AccessList.

Model (harness/, inference)

    impl From<TransactionSignedWire> for EthereumTxEnvelope<TxEip4844> {
        fn from(w: TransactionSignedWire) -> Self {
            let TransactionSignedWire { signature, transaction } = w;
            match transaction {
                TransactionWire::Legacy(tx) => Signed::new_unhashed(TxLegacy::from(tx), signature).into(),
                ... one arm per type; the 7702 arm maps the wire authorization list ...
            }
        }
    }

The wire transaction types have the same fields as the alloy types and are converted field by field.
alloy-consensus 2.1.1, alloy-eips 2.9.0, alloy-primitives 1.7.3 (asm-keccak) as in
RE-002-node115-alloy-typed-tx-hash, prefixed jemalloc, ThinLTO, overflow checks, default codegen units.

Result (offline.log)

- 5,781 bytes against 5,588; 938 instructions against 927; 65 calls each, in the same order with the same
  memcpy sizes (0x90, 0xc0, 0xb0, 0xd0, 0xa0) and the same initialize pairs.
- 889 of 927 mnemonics equal in order (ratio 0.9534); 850 of 927 instructions with numbers and registers
  masked (0.9115).
- The largest difference is the EIP-7702 arm: the build copies the whole wire transaction to the stack
  before the 0x176ed40 call; the node keeps most fields in the source and in the registers it loaded
  before the dispatch. The rest is stack-slot and register assignment.
- Negative results from scratch builds (not reproduced by offline.log, so no numbers are stated): codegen
  units 1 to 3 were further away and 4 to 16 gave the same body; TxEnvelope with TxEip4844Variant, and
  moving the alloy types whole instead of field by field, were much further away. For the 7702 arm,
  destructuring the wire value, partial moves in the arm, collecting first and matching on w.transaction
  were no better.

Open

- The 7702 copy and the register assignment. Field names of the wire types are alloy's; their real
  declaration order is not proved beyond the offsets used here.

Reproduce

    python3 -B research/work-items/RE-011-node115-evm-wire-tx-signed-176d6c0/compare.py OUTDIR
    (cd research/work-items/RE-011-node115-evm-wire-tx-signed-176d6c0 && sha256sum -c MANIFEST.sha256)
