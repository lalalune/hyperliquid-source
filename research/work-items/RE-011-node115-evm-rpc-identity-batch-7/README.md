# RE-011 · #3922 · How six RPC requests are decoded and answered

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
What does one poll of a block count, system transaction, transaction or
receipt request do between receiving parameters and returning a response?

## Evidence

- Change types: non-ui
- Proof of change: [Request polls](../../../src/evm-rpc/src/request_poll.rs) reconstruct the complete poll bodies of six methods. Six previously unregistered FDEs (13,706 bytes) qualify. All are among the 48 location-referencing FDEs of the [closure packet](../RE-011-node115-evm-rpc-closure/README.md), which now has 30 unregistered (118,578 bytes).
- Runtime logs: [Offline rebuild and tests](offline.log). Neither the target nor the comparison executable is run.
- Test results: Two rustc 1.95.0 rebuilds agreed. Three new crate tests check positional order, object parameters, and the payload and log text of the first bad argument.

Run from the repository root with Python 3.12 and pyelftools 0.33.

```sh
p=research/work-items/RE-011-node115-evm-rpc-identity-batch-7
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/evm-rpc/Cargo.toml
objdump -d -Mintel --start-address=0x2d0a2e0 --stop-address=0x2d0ab86 artifacts/node/115/hl-node
```

## #115 observations

| Method | Poll | Argument | Frame | Reply tag | Encoder |
| --- | --- | --- | ---: | --- | --- |
| eth_getBlockTransactionCountByHash | 0x2d03c50 | hash: B256 | 0x228 | 8 bytes | 0x22d3e70 |
| eth_getSystemTxsByBlockNumber | 0x2d05000 | number: BlockNumberOrTag | 0x1d0 | 8 bytes | 0x22d84e0 |
| eth_getTransactionReceipt | 0x2d09990 | hash: B256 | 0x200 | 16 bytes | 0x22d2a90 |
| eth_getBlockTransactionCountByNumber | 0x2d0a2e0 | number: BlockNumberOrTag | 0x1d0 | 8 bytes | 0x22d3e70 |
| eth_getTransactionByHash | 0x2d0b590 | hash: B256 | 0x238 | 16 bytes | 0x22d5be0 |
| eth_getSystemTxsByBlockHash | 0x2d0dfd0 | hash: B256 | 0x228 | 8 bytes | 0x22d84e0 |

Each poll copies the extension map, tests the parameters for an opening
brace, then reads either one object or the positional sequence. `[]` is an
empty sequence. A decoding failure is logged with the argument and type
names above and becomes the reply without creating a handler. Otherwise a
boxed handler runs on the server and the extension copy. The reply is
encoded with the id and response limit, and the original extensions are
moved into the response. The method names come from the registration chain
of batch 4.

The pointer that batch 1 called a request id is the address of this
extension copy, at +0x68 of the poll state. The id itself is at +0x18 and
reaches only the encoder.

## Interpretation and limits

The transaction and receipt replies use a 16-byte niche, so they begin
with a 16-byte-aligned optional value. Their sizes, 560 and 576 bytes, are
inferred from the copies. Field names and contents are not established.

The harness models the RPC library as a separate crate. Its non-generic
functions reach the polls by ThinLTO import, which is needed for these
bodies. One decoded argument must be a plain value. A one-element tuple
changes the copy order in the hash polls.

Handler frames are matched in size and in the fields the polls write. The
receipt frame holds one more word across its block read than the read
needs. Retaining the height or the store handle both reproduce the poll,
so that word is unresolved.

Zero raw-equal, six relocation-qualified, zero unmatched. There are 12,408
raw-equal bytes and 12,314/12,314 equal bytes outside 348 four-byte masks,
with no relaxations. The verifier also checks every reference against a
fixed address, the argument text, both jump tables and the unwind
call-site ranges. Each body rejects a changed byte, a short extent and a
missing relocation, and an equal-sized poll of another method is rejected.

Not included: four two-argument polls (0x2d04540, 0x2d058b0, 0x2d07e10,
0x2d0ab90). The same model has their sizes, but one landing-pad block is
placed differently, leaving 9 to 14 differing bytes each. Decoders,
encoders, handler bodies and cleanup actions after the call-site ranges
remain open. No gate change.
