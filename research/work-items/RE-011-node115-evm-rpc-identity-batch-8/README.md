# RE-011 · #3922 · How RPC requests read positional parameters

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
How does an RPC request read one argument from a parameter array, and what
error does it build when that fails?

## Evidence

- Change types: non-ui
- Proof of change: [Parameter sequence](../../../src/evm-rpc/src/param_sequence.rs) reconstructs the required-argument reader for six types and its two error constructors. Eight FDEs (5,860 bytes) qualify. Seven (5,441 bytes) are registered from this packet. The JSON error constructor at 0x2d10d80 was registered first by an #3929 packet, so its match here is only an independent check. They are library generics instantiated in the node and are tagged as vendored dependencies.
- Runtime logs: [Offline rebuild and tests](offline.log). Neither the target nor the comparison executable is run.
- Test results: Two rustc 1.95.0 rebuilds agreed. Four new crate tests check order, the end of the array, null and absent optional values, a bad value, and a missing bracket.

Run from the repository root with Python 3.12 and pyelftools 0.33.

```sh
p=research/work-items/RE-011-node115-evm-rpc-identity-batch-8
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/evm-rpc/Cargo.toml
objdump -d -Mintel --start-address=0x2d0fff0 --stop-address=0x2d1030b artifacts/node/115/hl-node
```

## #115 observations

| Function | Address | Bytes | Value decoder |
| --- | --- | ---: | --- |
| next, 20-byte value | 0x2d0f8f0 | 877 | 0x1d6b370 |
| next, 32-byte value | 0x2d0fc60 | 909 | 0x1d6b6b0 |
| next, bool | 0x2d0fff0 | 795 | 0x1d6b530 |
| next, transaction request | 0x2d10310 | 1,075 | 0x1d6c480 |
| next, index | 0x2d10750 | 769 | 0x1d6c160 |
| next, block number or tag | 0x2d10a60 | 798 | 0x1d6b1f0 |
| error from a JSON error | 0x2d10d80 | 419 | |
| error from a string | 0x2d10f30 | 218 | |

A reader tests one byte. `[` or `,` is skipped, `]` ends the sequence, and
anything else is quoted in the error data. It then decodes one JSON value
with a depth limit of 128 and removes the whitespace after it. A value that
fails to decode empties the sequence, so later reads report `No more
params`. Every failure has code -32602, the message `Invalid params`, and
the cause as data.

## Interpretation and limits

The types are named after the parameters of the six registered methods
whose polls call the readers; the verifier checks those calls. The 20-byte
type is identified only by its size. The request is modelled by its size,
alignment and first field, not its contents.

The shape is that of the public jsonrpsee parameter sequence. Value
decoders, the error object constructor and destructors are opaque models,
bound only by address. They are not matched here.

Zero raw-equal, eight relocation-qualified, zero unmatched. There are 5,280
raw-equal bytes and 5,252/5,252 equal bytes outside 152 four-byte masks,
with no relaxations. The verifier checks every reference, the constant
text, two vtable layouts and the unwind call-site ranges. Each body rejects
a changed byte, a short extent and a missing relocation, and a reader of
another value type is rejected.

Not included: the optional-argument reader at 0x2d0f5a0. Its source is
present and tested, but the model inlines it into its callers, so no body
was compared. No gate change.
