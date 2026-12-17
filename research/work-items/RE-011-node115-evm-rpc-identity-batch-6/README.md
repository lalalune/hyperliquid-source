# RE-011 · #3922 · What an abandoned RPC request releases

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Which state do the 15 asynchronous methods hold while a handler is
pending, and in what order is it released on cancellation?

## Evidence

- Change types: non-ui
- Proof of change: [Request futures](../../../src/evm-rpc/src/request_future.rs) reconstruct decoding, the boxed handler call and the response wrapper. Ten previously unregistered destructor FDEs (2,856 bytes) qualify. All 15 future tables from [batch 4](../RE-011-node115-evm-rpc-identity-batch-4/records.json) lead to one of the four wrappers.
- Runtime logs: [Offline rebuild and tests](offline.log). Neither the target nor the comparison executable is run.
- Test results: Two rustc 1.95.0 rebuilds agreed. Five new crate tests check release order on cancellation, rejected parameters, completion and a request that is never polled.

Run from the repository root with Python 3.12 and pyelftools 0.33.

```sh
p=research/work-items/RE-011-node115-evm-rpc-identity-batch-6
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/evm-rpc/Cargo.toml
objdump -d -Mintel --start-address=0x2df5910 --stop-address=0x2df5f2b artifacts/node/115/hl-node
```

## #115 observations

ELF VAs. The wrapper state byte is at +0x80 for the two simulation
methods and +0x88 otherwise. The nested handler frame starts at +0x48.

| Methods | Wrapper | Handler frame | State | Cleared on cancel |
| --- | --- | --- | --- | --- |
| eth_call | 0x2dd6bd0 | 0x2df5e00 | +0x30 | +0x31, +0x32, +0x33 |
| eth_estimateGas | 0x2dd7300 | 0x2df5cc0 | +0x30 | +0x31, +0x32 |
| eth_feeHistory, eth_getLogs | 0x2dd71d0 | 0x2df5ae0 | +0x38 | +0x39 |
| The other 11 | 0x2dd7f30 | 0x2df5910 | +0x38 | none |

In state 3 a wrapper drops the handler frame, then the extension pointer
at +0x38, then the id at +0x18. In state 0 it releases parameters, server,
extensions and id. A pending handler frame releases its boxed future at
+0x28 (or +0x20), the parameters, the server reference at +0x18, then the
extension copy at +0x20. The simulation frames have no extension field.
0x2df9330 frees the 32-byte extension map after its table destructor
0x2a030a0. 0x2df9080 takes the id's first two words by value.

At 0x2d0a353 the request poll allocates that 32-byte copy. At 0x2d0a42a it
tests the parameters for an opening brace, selecting object or array
decoding. The boxed frame there is 0x1d0 bytes with the table 0x64457c0.

## Interpretation and limits

The cleared bytes are drop flags for arguments moved into the handler.
One, two and three flags match one owned argument, the transaction and
state overrides, and those plus block overrides. These argument names are
inferred. The map type is inferred from its size, table destructor and
helper shape.

The models are compiled as a library with 16 codegen units and then
linked with ThinLTO. One codegen unit, or the same code in the executable
crate, leaves the boxed release out of line on the unwind path and does
not reproduce the handler bodies. This is evidence about the partitioning
of this code only. The batch 3 mismatch was built with one unit and
should be retried this way.

| Allocation | FDEs | Bytes | Raw equal | Equal outside masks |
| --- | ---: | ---: | ---: | ---: |
| evm-rpc handler frames | 4 | 1559 | 1371 | 1359/1359 |
| Vendored wrappers and helpers | 6 | 1297 | 1069 | 1053/1053 |

The handler frames are assigned to evm-rpc because the polls containing
them reference evm_rpc.rs line 94. Zero raw-equal, ten relocation-qualified,
zero unmatched. The masks are 111 four-byte PLT32 or GOTPCREL fields, with
no relaxations. The verifier separately resolves all 111 to a fixed target
per symbol, and rejects exchanged handlers. Each body also rejects a changed
byte, a short extent and a missing relocation.

The polls themselves, the handler calls behind the traits, the response
encoding and unwind tables remain open. These FDEs are outside the 48
location-referencing FDEs, so 36 of those are still unregistered. No gate
change.
