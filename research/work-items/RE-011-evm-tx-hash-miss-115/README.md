# RE-011: transaction-by-hash index miss on node #115

- Component: EVM RPC and store
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source baseline: `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`
- Protocol reference: [Ethereum Execution APIs transaction methods](https://github.com/ethereum/execution-apis/blob/main/src/eth/transaction.yaml)
- Coordinates: ELF link-time virtual addresses before load bias
- Scope: successful request decoding followed by an absent hash index entry, with the first divergent branches for a populated index. Static observation only.

## Reproduce

Run from the repository root with the pinned #115 artifact:

```sh
python3 -B research/work-items/RE-011-evm-tx-hash-miss-115/verify.py
```

The verifier uses Python 3.14.7 and the repository's ELF and FDE parsers. Initial instruction inspection used Capstone 5.0.7 in x86-64 mode. The verifier reads the target, verifies its digest and checks raw instructions, linked relative relocation addends and read-only data. It starts no target executable, network service or external program.

## Registration and dispatch

The registration at `0x2a0630b` loads method text from `0x602506`, passes its length of 24 and calls `0x2d02860`. The registration adapter attaches the table at `0x6450818` and calls the relocated registration function at `0x2f1bce0`. Table slot `+0x18` relocates to `0x2dd5900`. That callback returns a descriptor with table `0x6450b28`, whose slot `+0x18` relocates to `0x2d0b590`. The request handler attaches lookup future table `0x64456a8` and calls its slot `+0x18`, relocated to `0x2a267a0`.

## Lookup and null result

1. `0x2a26ad5` calls `0x2698760` with the validated hash. The helper copies 32 bytes from its hash argument, concatenates them after a store-supplied prefix and calls the byte lookup helper `0x2a0d810`. The two-part key concatenation and the absence of an additional byte in the second concatenation are visible at `0x2698803` and `0x2698843`–`0x269886b`.
2. The lookup call at `0x2a0d87c` passes the key and an error out-pointer. With both the error out-pointer value and returned value pointer zero, `0x2a0d98a`–`0x2a0d9a4` sets the lookup words to `(0x8000000000000000, 0)`. At `0x269889a`–`0x26988b5`, the caller recognizes the sentinel and branches to `0x2698982`, where it writes a zero output discriminant.
3. At `0x2a26ada`, a zero discriminant branches to `0x2a26ba9`, producing response words `(2, 0)`. The outer callback checks separately for pending `(4, 0)` and remaps `(3, 0)` at `0x2d0b990`. It preserves `(2, 0)` and calls the response builder `0x22d5be0` at `0x2d0bb03`.
4. The builder calls `0x260bf60`. The serializer emits the six-byte field name `result` from `0x5f2613` at `0x260c0d2`. The pair `(2, 0)` takes the literal branch at `0x260c132` and writes four bytes from `0x459f48`, which contains `null`. A pair with different words takes the other path at `0x260c14f`.
5. A nonzero returned value pointer with no error takes `0x2a0d944` and produces sentinel words `(0x8000000000000000, 1)`. In `0x2698760`, this enters the value decoder path and can produce a nonzero output discriminant. The lookup future takes a different arm for that discriminant and calls `0x2a0c920`. A populated store therefore needs a real lookup and location decode before selecting a response.

## Normal-input projection

For a decoded 32-byte hash carrying bytes `00 01 ... 1f`, the two copied sixteen-byte spans are `000102030405060708090a0b0c0d0e0f` and `101112131415161718191a1b1c1d1e1f`. If the store supplies an illustrative two-byte prefix `1234`, the pointer and length at the lookup boundary describe these 34 bytes:

```
1234000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
```

The prefix here is an example input. Its actual persisted value is unresolved. Keeping those key bytes fixed, a zero result pointer with no storage error selects the nullable response, while a nonzero result pointer with no storage error reaches `0x1a17fb0` with parser setup that stores `0x20` at `[rsp+0x22]`. The value decoder's observed discriminant 9 advances to `0x2698937`, sets the output discriminant to 1, and reaches `0x2a0c920` through the caller's occupied branch. These are two static branch traces on the same projected key. No validator or captured binary executed the example.

## Results and limits

The verifier checked 10 selected FDE ranges, five relocations, 33 instruction windows and five data windows. It rejected a changed lookup instruction, a changed serializer instruction and a changed null literal using its comparison stage independently of the target digest. The denominators are the explicitly selected ranges, slots and windows. No function-equivalence or component gate is claimed.

The existing [EVM RPC closure packet](../RE-011-node115-evm-rpc-closure/records.json) records the method text at `0x602506`. The selected callback and storage branches in this packet bind that method to the concrete miss and occupied-index paths and trace the miss through result serialization. The baseline [fee-history packet](../RE-011-evm-fee-history-115/README.md) already names a common store lookup helper used by a separate RPC method.

The reconstructed HTTP handler currently emits a generic method, height and ABCI-root object for this RPC method. Its engine exposes raw `EvmStateStorage` records. This packet leaves the transaction hash-index prefix, persisted value schema, backend hydration, populated responses and malformed-parameter handling unresolved. Empty raw EVM state and an absent entry in the RPC transaction index are distinct observations. This change leaves the HTTP handler unchanged until the index can supply an authoritative answer.
