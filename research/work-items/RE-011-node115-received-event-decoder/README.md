# RE-011: node 115 `Received(address,uint256)` log decoder (localization, not matched)

Issue 3918, component `evm`. Target: Linux x86-64 node 115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses.

**Question:** what is the uncovered 510-byte function `0x3897560..0x389775e` (listed as
`hype_received_event_parser` in `RE-011-node115-evm-closure/records.json`), and does a public
`alloy-sol-types` build reproduce it?

**Prior work:** `RE-011-node115-evm-identity-batch-1` already lists this function as open (474 to 664 bytes
across five profiles, alloy-sol-types 1.6.1 tag layout). This packet adds binary-checked facts (caller,
emitter filter, keccak topic 0, drop calls) and the wider dependency sweeps below; it does not supersede that note.

**Result:** it is localized, not matched. No byte window is registered and no identity credit is claimed.

## Observations (checked by `verify.py` against the target)

- `0x3897560..0x389775e` is one complete FDE (510 bytes). Its only direct caller found is
  `0x4210124` inside the FDE `0x42100c0..0x42106a0`.
- The caller first compares the log address at `+0x38` with `0x2222222222222222222222222222222222222222`,
  then passes the topics slice and the data slice of the log (4 scalars) to the decoder.
- The decoder compares topic 0 with a 32-byte constant equal to `keccak256("Received(address,uint256)")` =
  `0x88a5966d370b9919b20f3e2c13ff65706f196a4e32cc2c12bf57088f88525874` (computed by the script).
- Result tags written: `0x0b` (topic list length mismatch text), `0x07` (signature-hash mismatch with the
  name `Received(address,uint256)` and the expected hash), `0x01` (data shorter than 32 bytes), `0x0c` (Ok).
  Ok stores the `uint256` at `+0x08` and the 20 address bytes taken from topic 1 at `+0x28`.
- It calls `0x38f9750` twice. That body is the `alloy_sol_types::Error` drop glue already registered by
  `RE-011-node115-evm-identity-batch-2` (dependency code); both calls drop a constant tag `0x01` value.

## Inferences

- The shape is `alloy_sol_types::SolEvent::decode_raw_log` for a `sol!` event
  `Received(address indexed user, uint256 amount)`, reached through `decode_log_data` on logs from the
  `0x2222...2222` system address. Tag numbering fits alloy-sol-types 1.6.1 or later (`InvalidEventSignatureHash`
  became a dedicated variant in 1.6.1; 1.6.0 used `Error::custom`). The two drops fit the eager
  `ok_or(Error::Overrun)` calls in `Decoder::peek_len_at` and `Decoder::peek`.
- This is generic dependency code instantiated for a first-party event type, not first-party logic.

## Negative results (raw outputs in `offline.log`)

`harness/` (rustc 1.95.0, thin LTO, overflow checks; the batch-2 harness plus this event) builds three
candidates: naturally outlined `decode_raw_log` at 474 and 484 bytes, and an `inline(never)` slice wrapper
at 486 bytes. None is 510 bytes. Remaining differences: the target zero-fills bytes `1..0x18` of the short-data
error, reads the data word straight from the input instead of a stack copy, and has a 0x98 frame (0xa8 built).
Not fixed by: alloy-sol-types 0.8.15-0.8.26 (with and without validation), 1.1.3-1.8.1, alloy-primitives
1.6.1-1.8.1 under sol-types 1.6.1, ruint 1.16.0-1.18.0, copied vs borrowed topics, `decode_raw_log_validate`,
a separate caller crate, `codegen-units = 1` or fat LTO. The sweeps used scratch scripts that are not part of
this packet; their raw outputs are kept in `offline.log`.

## Unknowns

- The exact source shape or dependency revision behind the three differences above.
- Whether other callers reach `0x3897560` indirectly (only direct `call rel32` sites were searched).

## Reproduce

```sh
(cd research/work-items/RE-011-node115-received-event-decoder && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-011-node115-received-event-decoder/verify.py
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-011-node115-received-event-decoder/harness/Cargo.toml
python3 -B research/work-items/RE-011-node115-received-event-decoder/verify.py --rebuild
```

The `--rebuild` leg fails if any candidate reaches the target size, so the packet gets re-reviewed.
