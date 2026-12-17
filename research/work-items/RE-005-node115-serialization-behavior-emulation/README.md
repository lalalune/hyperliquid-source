# RE-005 Node #115 Serialization (`bincode_fork`) Behavior Emulation & Differential Closure

This packet runs pinned node #115 machine code inside the shared offline x86-64
interpreter `tools/x86_115.py` (never executing the captured binary) and checks
`src/bincode-fork` against **268** live emulated vectors across **10** `#115`
functions:

- **Target binary:** `artifacts/node/115/hl-node` (Linux x86-64)
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `serialization` (`z_forks/bincode-fork`)

## Emulated Node #115 Entry Points (`vectors.tsv`, 268 vectors)

1. **`<IntegerType as Debug>::fmt` (`0x1609a40..0x1609a6c`, 13 vectors):** All 13
   `IntegerType` tags (`0..=12`, `U8`..`Reserved`) reading `.rodata` `0x46aa30`
   and `.data.rel.ro` `0x6403308`.
2. **`<DecodeError as Display>::fmt` (`0x1609a70`) & `<&DecodeError as Debug>::fmt`
   (`0x16087a0`, 19 vectors):** Verifies `Display` delegates directly to `Debug`
   (`0x16087a0`) and captures all 18 `DecodeError` variant names (`0..=17`) and
   exact field names in order.
3. **`varint_decode_u32_slow` (`0x5822490`, 58 LE+BE vectors),
   `varint_decode_u64_slow` (`0x58225c0`, 74 LE+BE vectors), and
   `varint_decode_usize_slow` (`0x5822710`, 74 LE+BE vectors) with real
   `cold_invalid_int` (`0x5822700`, GOT `0x64e7f78`):**
   Exercises both `Endian::Little` (`RDX=0`) and `Endian::Big` (`RDX=1`,
   `rol $8` / `bswap`) branches across single-byte `<251`, 2-byte `251`, 4-byte
   `252`, 8-byte `253`, invalid markers `254`/`255` (`InvalidIntegerType`),
   empty & truncated slices (`UnexpectedEnd { additional }`), and exact cursor
   progression (`consumed`).
4. **Full `DecoderImpl<SliceReader>` fast+slow+limit entry points
   `0x5821150` (`u32`, 10 vectors), `0x5821250` (`u64`, 10 vectors), and
   `0x5821340` (`usize`, 10 vectors) with live GOT slow-path dispatch
   (`0x64e7f70`, `0x64e6c38`, `0x64e7f80`) + `cold_invalid_int` (`0x64e7f78`):**
   Verifies `LimitExceeded`, cumulative `bytes_read` tracking, fast-path
   `len > 4`/`len > 8` (`consumed=0` on invalid tags `253..=255`), and slow-path
   `len <= 4`/`len <= 8` (`consumed=1` on invalid tags `253..=255`).

## Component Wire-Codec Completeness & `GossipResponseWire` Reconciliation

- All **29/29** `serialization` crates pass clean empty-`CARGO_HOME` offline
  tests (`295+` tests, `0` registry deps; verified in
  `RE-005-node115-serialization-built-closure`).
- While the immutable single-branch micro-crate
  `src/node115-gossip-response-v2-envelope` (manifest-pinned in
  `RE-005-gossip-response-v2-envelope-115`) focuses strictly on the Variant `2`
  envelope selector, the primary `serialization` crate `src/bincode-fork`
  implements and tests **all three** `GossipResponseWire` variants (`0` =
  `ClientBlocks`, `1` = `Addresses`, `2` = `Status`, plus tag-`>=3`
  `UnexpectedVariant` rejection) in `src/de.rs`, `tests/response_wire.rs`, and
  `tests/behavior_emulation_115.rs`, leaving **0** unimplemented response
  variants in the `serialization` component.

## Reproduction

```bash
python3 research/work-items/RE-005-node115-serialization-behavior-emulation/emulate.py
python3 -m unittest tests/test_serialization_behavior_emulation_115.py -v
```
