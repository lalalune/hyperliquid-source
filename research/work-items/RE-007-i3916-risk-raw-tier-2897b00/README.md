# RE-007 #3916 · Raw margin tier MessagePack writer

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `b746c1264e`. The question is whether the unregistered risk
residual at ELF VA `0x2897b00` writes the two fields of a raw tier to an owned
buffer. Scope is one complete .text FDE, ending at `0x2897d19` exclusive.

## Observations

The two callers in the log contain five direct calls. The writer selects
a two-entry map (0x82) or two-element array (0x92) using the byte at writer
offset 27. In named mode the code embeds fixstr keys `lowerBound` and
`maxLeverage`. After the first key it reads the input qword at offset zero.
It passes a pointer to input offset eight and the eleven-byte name
`MaxLeverage` to the second serializer. That callee checks for the MessagePack
extension name and normally zero-extends one byte at `0x22751a7` before calling
the same unsigned writer. The extension error references `expected tuple`.

| Object offset (decimal) | Target VA | Binding |
| --- | --- | --- |
| 159 | 0x25e9f10 | rmp write_uint, unsigned thresholds and nine reserve calls |
| 262 | 0x601f3a | .rodata MaxLeverage, compared with the object section |
| 283 | 0x2275170 | byte newtype writer, delegate at 0x22751b0 |
| 374, 407, 447, 484, 520 | 0x231e050 | alloc RawVec reserve, checked length addition |

## Interpretation and limits

The risk allocation follows the RE-001 bracket lead and the existing risk
RawMarginTier visitor. The field pair agrees with the independently reconstructed
type in `src/node115-alt-trading-action-serialize/src/vote_global.rs`.
The original Rust type name and module ownership remain inferences. The
neighboring borrowed writer at 0x28979c0 has separate assets attribution.
Cell preserves the observed load order. Unread configuration bytes are opaque.
This writer encodes the supplied byte without establishing an allowed leverage
range, price units or margin policy.

The initial derived serializer inlined the newtype helper. The explicit
writer in src/main.rs keeps the helper separate, uses the pinned local rmp
and rmp-serde dependencies and retains the shared reserve ABI with a second
element size. No object operand was filled from the node. Two builds give
505/537 raw-equal bytes and 505/505 equal outside eight four-byte RELA
fields (PLT32 calls and one PC32 literal, all addends -4). See records.json
and offline.log for symbols, bytes and rejected controls. Helper bodies, CFI,
linker layout and whole-component identity remain open. No helper credit or
gate change. Next check whether the other two raw tier serializers in this
bracket use the same field widths and error paths.

## Replay

From this directory on Linux x86-64 with the Python modules recorded in the log,
run the following commands. Only the Rust test build is executed.

```sh
python3 verify.py
cargo +1.95.0 test --offline --locked
sha256sum -c MANIFEST.sha256
```
