# RE-008 #3911 | Consensus verification error Display 0x5aa86a0

Consensus, Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses. No captured code executed.

## Result

One new window, [0x5aa86a0, 0x5aa9041), a complete 2465-byte function: the
`core::fmt::Display` impl of the 46-variant consensus error (messages
`Hardfork mismatch ..`, `Failed to verify qc signature`, `Proposer equivocation ..`,
`Rpc request failed for every peer asked`, `Tx too large: ..`). It was on the transport
part list (address proximity) but is not transport code: every message and field type
is consensus verification. It is registered under `consensus` in
`research/byte-windows/consensus-error-display.json`.

The rebuild in [src/lib.rs](src/lib.rs) is a `thiserror` 2.0.21 derive (vendored copy)
built with rustc 1.95.0, ThinLTO, codegen-units 16. Its function is 2465 bytes. All
2053 bytes outside the 103 relocation fields (77 PC32, 26 GOTPCREL, 412 bytes) are equal
to #115; 2102 bytes are equal raw. [check.py](check.py) also binds every field to a role
on both sides and requires:

* the 46-entry jump table (#115 0x939df0) sends every tag to the same arm offset;
* each of the 26 `fmt::write` template fields decodes to the same text, and each of the
  20 `write_str` literals (with its length) is the same string;
* each of the 26 `fmt::write` calls goes through the #115 GOT slot 0x64df6f0;
* the 30 formatter-pointer fields map the 11 #115 formatters one to one onto the
  rebuild's `<&T as Display/Debug>::fmt` instances ([records.json](records.json) `callees`);
* flipping any one of the 2053 compared bytes is rejected.

Two builds give the same bytes. Counts are in [offline.log](offline.log).

## How the type was recovered

[decode.py](decode.py) walks the jump table and reads each arm: the 1.95 compact
`fmt::Arguments` template (length-prefixed literal pieces, 0xc0 for an argument,
0 at the end) or the `write_str` literal, and for every argument the field offset in
the enum and the formatter address. Field types in the source are stand-ins chosen
for the observed size and alignment (20-byte validator and broadcaster addresses,
32-byte block and transaction hashes, 16-byte Hardfork pair, u64 Round, String,
usize, Ipv4Addr, a 4-byte node IP and its Option). The 72-byte size of the enum
follows from them and is asserted at compile time.

Variant 38 (`Tx unexpected broadcaster: {} {}`) prints the broadcaster at +1 first and
the transaction hash at +0x15 second, but its fields are declared hash first:
`V38(TxHash, Broadcaster)` with `{1:?} {0:?}`. Declared in display order the function
is 2466 bytes and the check rejects it ([control.sh](control.sh), logged).

## Interpretation and limits

* Observed: messages, tags, field offsets, formatter identities by address, the
  `fmt::write` GOT slot, the code bytes.
* Inferred: Display versus Debug per argument. The template does not encode it; this
  source uses `{:?}` where the #115 formatter is registered as a Debug impl
  (ConsensusTxHash 0x4d99280, BlockHash 0x59408a0, Broadcaster 0x57d1540, the Option
  formatter 0x4d9b540) and `{}` elsewhere. The choice does not change this function.
* Unknown: real type and variant names; variants whose message prints no field may
  carry payloads that this function never reads. The formatter bodies are not part of
  this window.
* The jump table at 0x939df0 is data and is compared here but not registered as a data
  window. Unwind is left to the bulk unwind run. No gate changes.

## Offline replay from the repository root

```
bash research/work-items/RE-008-i3911-consensus-error-display/build.sh
python3 research/work-items/RE-008-i3911-consensus-error-display/check.py
bash research/work-items/RE-008-i3911-consensus-error-display/control.sh
python3 research/work-items/RE-008-i3911-consensus-error-display/decode.py
python3 tools/run_tests.py --only tests/test_consensus_error_display_115.py
```
