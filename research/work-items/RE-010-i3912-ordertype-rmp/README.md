# RE-010 · #3912 · OrderTypeWire MessagePack serializer (0x4497bc0)

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses. The
captured node was only read, never executed.

## Result

One complete #115 function, 0x4497bc0..0x4497d57 (407 B), equals the rebuilt
`<OrderTypeWire as Serialize>::serialize` for `&mut rmp_serde::Serializer<&mut Vec<u8>>` outside its
twelve four-byte relocation fields: 359 of 407 bytes are raw-equal, and each of the 359 non-field
bytes flipped once is rejected (`packet.py --verify`). The source is the existing type in
`src/node115-alt-trading-action-serialize/src/types.rs` (`Limit { tif: Tif }`, `Trigger(Trigger)`),
unchanged.

## Observations (from #115)

- `[rsi+9] == 2` selects `Limit` (the niche of the `Trigger` variant's `tpsl` byte). Both arms
  write a one-entry map (`rmp::encode::write_map_len` 0x3d4f6d0) and the variant name with
  `write_str` 0x41c6110: `limit` (0x7d0f30, 5 B) or `trigger` (0x7d0f35, 7 B).
- `Limit` then tests the serializer's runtime `is_named` byte at `[ser+0xb]` (rmp-serde 1.3.0
  `RuntimeConfig` behind an 8-byte writer), writes a map or array header of one (`write_array_len`
  0x3d50270), the key `tif` (0x7d0dc8, 3 B) when named, and calls the `Tif` serializer 0x4497300
  (registered by RE-006-order-status-5196f30). `Trigger` calls 0x4215940 (not registered).
- No other #115 function of 407 bytes has these bytes outside the twelve fields (masked FDE scan,
  `offline.log`).

## Reference checks

The field values are decoded from #115 (not predicted by a link). The three string literals are
equal by content, the `Tif` call leads to a function-equal body, and eight call fields lead to
functions that differ from this build's: the harness links rmp 0.8.15 like
RE-010-alt-action-serializers (`write_map_len` 735 B here, 713 B in #115) and its `Trigger` serializer
is 656 B against 644 B. Those callee bodies are not claimed.

## Method

`harness/` is the RE-010-alt-action-serializers harness manifest and lock (package renamed) with a
new `main.rs`: three `rmp_serde::to_vec_named` entry points (`Action`, `Order`, `OrderTypeWire`).
The direct `OrderTypeWire` entry is a build device: without it the serializer is inlined into the
`Order` writer (the RE-010 harness has no out-of-line rmp instance). `packet.py` is the script of
RE-010-i3912-agent-name-trim, unchanged. A trial with the vendored rmp 0.8.14 gave the same window
body but other callee sizes (672 B), and was not kept.

## Attribution

Action wire format (order type), component `action-wire`, first-party. The window comes from a
compiled body; its relocation fields hold values decoded from #115.

## Reproduce

```sh
sh research/work-items/RE-010-i3912-ordertype-rmp/rebuild.sh "$TMPDIR/ot"
python3 -B research/work-items/RE-010-i3912-ordertype-rmp/packet.py --packet research/work-items/RE-010-i3912-ordertype-rmp --verify
python3 tools/run_tests.py --only tests/test_ordertype_rmp_115.py
```

`offline.log` holds the commands and outputs from a fresh build.
