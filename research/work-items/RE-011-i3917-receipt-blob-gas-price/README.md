# TransactionReceipt blob_gas_price JSON writer at 0x29a0440

Issue 3917, worker bridge-p01. Target: Linux x86-64 node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static ELF virtual
addresses, exclusive ends.

Question: what is the 234-byte function at [0x29a0440, 0x29a052a)? It is on the bridge part
list only because of address proximity.

## Observations

- `serde_core::ser::SerializeMap::serialize_entry` at 0x2596350 (already registered as
  `node115-i3929-hcw1-2596350`) ends with a tail jump to 0x29a0440. Its caller 0x299db20 writes the
  keys of an Ethereum RPC transaction receipt.
- 0x29a0440 loads `&Option<u128>` through one pointer (`mov rax,[rdi]`). On `Some`, it formats the
  value with ruint's `LowerHex` (0x29fcf00) into a 128-byte stack buffer. It then calls
  `serde_json::ser::format_escaped_str` (0x25bf160) and maps the error with
  `serde_json::Error::io`. On `None`, it writes `null` with `std::io::Write::write_all` (0x22f2f70).
  The panic location is `ruint/src/support/serde.rs:48:10`.
- That `write_all` instance fails with ErrorKind OutOfMemory (0x26) and a 24-byte message. This is
  jsonrpsee's bounded reply writer, `BoundedWriter`.

## Result

`crate/` is the crate of
[RE-011-i3924-eth-rpc-json-writers](../RE-011-i3924-eth-rpc-json-writers/) with the same
`Cargo.lock` (serde_json 1.0.154, alloy-rpc-types-eth 2.1.1, ruint 1.21.1, jsonrpsee 0.26.1). Its
`main` is cut down to serialize only `TransactionReceipt` and `Vec<TransactionReceipt>` through
`MethodResponse::response`. The linked binary then holds
`TransactionReceipt::serialize::__SerializeWith::serialize` (the `blob_gas_price` field,
`#[serde(with = "alloy_serde::quantity::opt")]`) at 234 bytes. It equals node 115 at 0x29a0440 in
every byte outside its 13 linker relocation fields. All 13 destinations compare equal by content:
callee bodies, GOT callees, data, and the panic location. `offline.log` holds the output.

Registered under component `evm-rpc`, dependency `vendored-crates`. This is upstream alloy, serde_json
and ruint code instantiated for the node's RPC server, so it is no first-party bridge credit.

## Inference

With all six reply types of the i3924 crate, `quantity::opt::serialize::<u128>` is an out-of-line
231-byte function (one direct caller, the tail jump at 0xbb3b1 of that build). The wrapper is folded
into its `serialize_entry`. With the receipt alone, the opt serializer is inlined into the wrapper and
the wrapper stays out of line, as in the node. Why the inliner splits differently was not
established. It is a property of this crate's instance set and codegen units, not a claim about the
node's own build settings.

## Negative results and unknowns

- The six-type i3924 crate has no 234-byte function equal to the target (`offline.log`).
- The same receipt-only build also yields a 325-byte
  `ReceiptDeserHelper::visit_map::__DeserializeWith::deserialize` that equals 0x29a0530 outside
  relocations. Two destinations differ, so it is not registered. Its panic location is serde_json
  `read.rs:597:9` here and `read.rs:570:9` in the node. Line 570:9 is `self.index += 1` in serde_json
  1.0.140, so the node's receipt deserializer runs on a second serde_json copy, 1.0.140. Its ruint
  `Deserialize` callee differs for the same reason. Pinning 1.0.140 in this crate fails: serde_with 3
  needs a newer serde_json. Reproducing it needs a path copy of serde_json 1.0.140 beside 1.0.154.

## Reproduce

    python3 research/work-items/RE-011-i3917-receipt-blob-gas-price/verify.py
    python3 research/work-items/RE-011-i3917-receipt-blob-gas-price/verify.py --build
    python3 -m unittest tests.test_evm_rpc_i3917_receipt_blob_gas_price_115

`verify.py` is the i3924 packet's verifier unchanged. `spec.json` lists the window.
