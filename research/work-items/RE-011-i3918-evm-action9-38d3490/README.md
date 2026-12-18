# RE-011: CoreWriter action 9 `(address,string)` behavior

Issue #3918, component `evm`. Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
The captured node was only read and disassembled, never executed.

**Question:** what input behavior is established for the remaining unchecked CoreWriter action-9 decoder at
`0x38d3490..0x38d3880`?

**Result:** `src/evm/src/system.rs` now exposes an independently authored payload decoder with tests for the
statically established admission rules and dynamic string decoding. This is behavioral reconstruction only:
no candidate matched the target body, no matched window is registered, and no acceptance gate changes.

## Static observations

- The action-9 parser arm at `0x38bfdb6` calls head check `0x38bee80` at `0x38bfdbc`. A false result branches
  from `0x38bfdc3` to common rejection at `0x38c0323`. It then calls `0x38d3490` at `0x38bfdd7`; an absent
  decoded value branches from `0x38bfde7` to the same rejection.
- FDE extents are 660 bytes for `0x38bee80..0x38bf114`, 999 bytes for `0x38d3490..0x38d3877`, and 529 bytes
  for dynamic-string helper `0x392c7a0..0x392c9b1`. Nine `int3` bytes follow the decoder FDE through the next
  function's aligned start at `0x38d3880` (a 1,008-byte slot, not a 1,008-byte FDE). The decoder calls the
  dynamic-string helper at `0x38d350f`.
- The head requires at least 96 input bytes. It checks zero address padding at offsets `0..11`, a zero prefix
  for the offset word at `0x20..0x3e`, and low offset byte `0x3f == 0x40` (64). It checks zero length-word
  bytes `0x40..0x5e`; byte `0x5f` is unconstrained by that check, so the maximum admitted length is 255 bytes.
- Alloy 1.6.1 `PackedSeqToken::decode_from` uses `peek_len(len)`, so the exact string bytes are required but a
  complete final padding word and zero trailing bytes are not. `String::valid_token` rejects invalid UTF-8
  before detokenization. The implementation reads `96..96 + payload[95]` and ignores later bytes.

## Reconstruction

`decode_core_writer_action9` returns the 20 address bytes and borrowed UTF-8 string. Its explicit errors cover
truncation, nonzero address padding, an offset other than 64, a length above 255, and invalid UTF-8. Field names
are descriptive; the target establishes the ABI types, not application-level names.

Four Rust tests cover empty, Unicode, and 255-byte strings; every short head length; bad address padding and
offset; the 256-byte rejection; truncated string data; invalid UTF-8; and ignored trailing/nonzero padding bytes.
These are target-grounded behavioral tests, not evidence that the Rust compiler emits the target function.

## Unsuccessful byte-identity candidates

Offline Rust 1.95.0 builds produced these candidate body sizes; none equals the 999-byte target:

| Source form | Bytes |
| --- | ---: |
| `abi_decode_sequence_validate` | 1,563 |
| `abi_decode_params_validate` | 1,563 |
| `abi_decode_validate` | 1,789 |
| explicitly outlined free `abi::decode_sequence` | 842 |
| explicitly outlined `Decoder::decode_sequence` | 886 |

The 886-byte build vectorizes address-padding checks while the target uses scalar checks. Whether this is due
to dependency version or source/code-generation ownership is unresolved. Exact `alloy-primitives` 1.6.1 sources
were unavailable offline; the builds used vendored `alloy-sol-types` 1.6.1 and `alloy-primitives` 1.7.3 with
default features disabled. No dependency downloads or target execution were used.

## Reproduce

```sh
(cd research/work-items/RE-011-i3918-evm-action9-38d3490 && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-011-i3918-evm-action9-38d3490/verify.py
python3 -m unittest tests.test_evm_action9_115
cargo +1.95.0 test --offline --locked --manifest-path src/evm/Cargo.toml action9_tests
```

The verifier authenticates the target digest, decodes the three FDE extents with repository tools, checks direct
call destinations and rejection branches, and verifies all 74 scalar zero-byte comparisons. `target.txt` retains
the relevant raw `objdump` disassembly. `negative-results.json` retains the negative build measurements.

## Limits

No compiled-body equality, caller/helper equivalence, complete CoreWriter execution reconstruction, matched-window
registration, or milestone completion is claimed. The head-check, decoder, helper, and caller bodies remain outside
any identity credit from this packet.
