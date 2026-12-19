# RE-007 #3916 · Fill liquidation record JSON serializer (0x514c7b0)

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses. The captured program was never run.

- Component: `risk` (#3916), next to the registered `LiquidationMethod` serializer (0x545ea10, risk).
- Claim: the complete .eh_frame FDE `0x514c7b0..0x514c8f7` (327 B) matches
  `<LiquidationInfo as Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>>` from one Rust 1.95.0
  build of [src/main.rs](src/main.rs): 293/327 raw, 291/291 outside nine relocation fields. Every destination is
  checked in the target. One new window, not raw-equal.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, pyelftools 0.33, GNU c++filt and Rust 1.95.0
(serde 1.0.228 and serde_json 1.0.154 with `raw_value` from the local Cargo registry, as in
RE-012-i3921-info-api-outcome-meta-115):

```sh
d=research/work-items/RE-007-i3916-liquidation-info-json
python3 "$d/verify.py"
CARGO_TARGET_DIR=work/liq cargo +1.95.0 test --release --offline --locked --manifest-path "$d/Cargo.toml"
python3 tests/test_liquidation_info_json_115.py
sha256sum -c "$d/MANIFEST.sha256"
```

`verify.py` builds the crate twice from clean target directories (opt-level 3, ThinLTO, 16 codegen units, saved
objects, v0 symbols), requires the two builds to agree, compares the function with the target and rejects nine
corruptions. `--write` refreshes `body.bin` and `records.json`. [offline.log](offline.log) is the raw output, with the
workspace prefix and cargo warning context removed.

## What the body does

It writes a JSON object with three keys, compact formatter:

1. `liquidatedUser` (`Option<20-byte user>` at `+8`, tag byte first) only when it is `Some`
   (`skip_serializing_if = "Option::is_none"`), through `serialize_entry` at FDE 0x5072c50.
2. `markPx` (8 bytes at `+0`) through `serialize_entry` at FDE 0x507efc0, which tail-calls 0x57cdcf0: that body
   loads a double and writes it as a quoted decimal string.
3. `method` (one byte at `+0x1d`) through `serialize_entry` at FDE 0x50a1580, which tail-calls the registered
   `LiquidationMethod` serializer at 0x545ea10 (`"market"` or `"backstop"`).

The `Compound` state check before each entry and the error path (`Error::syntax` through GOT slot 0x64e0b08 with
code 10, line 0, column 0) are serde_json `raw_value` code. The closing `}` uses the `RawVec` reserve helper at
0x5963a10.

| Object offset | Relocation | node #115 destination |
| --- | --- | --- |
| 71 | PC32 key | `liquidatedUser` at 0x91e401 |
| 84 | PLT32 `serialize_entry::<str, Option<User>>` | FDE 0x5072c50 |
| 106 | PC32 key | `markPx` at 0x91e40f |
| 122 | PLT32 `serialize_entry::<str, Px>` | FDE 0x507efc0 |
| 144 | PC32 key | `method` at 0x91e415 |
| 160 | PLT32 `serialize_entry::<str, LiquidationMethod>` | FDE 0x50a1580 |
| 240 | GOTPCRELX `Error::syntax` | GOT 0x64e0b08, RELATIVE to an FDE start |
| 281, 317 | PLT32 `do_reserve_and_handle` | FDE 0x5963a10 |

## Callers and ownership

The only caller is the direct call at `0x5081cae` in FDE `0x5081bd0..0x5081dab`, a
`serialize_entry::<str, Option<LiquidationInfo>>` that writes `null` when the method byte holds the `None` niche (2).
The neighbouring fill record serializer at 0x514c900 writes the keys `coin`, `px`, `sz`, `side`, `time`,
`startPosition`, `dir`, `closedPnl`, `oid`, `crossed`, `fee`, `builderFee`, `tid`, `cloid`, `liquidation`, ...
The window is filed under `risk` because the record describes a liquidation and its method serializer is a
registered risk window.

## Inferences and limits

- Names are stand-ins except the JSON keys. The `User` and `Px` serializers in the source are simplified: only the
  call sites in this function are compared, not their bodies.
- The caller at 0x5081bd0 is 339 bytes in a probe build of the same source against 475 bytes in the target and is not claimed.
- The three `serialize_entry` callees are other windows and are not counted here.
