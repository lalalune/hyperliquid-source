# RE-011 #3917: Bridge2 dvp element writer 0x41abee0

Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Neither ELF is executed.

## Result

`probe/`, built by `cargo +1.95.0 build --offline --locked --release` (opt-level 3, ThinLTO, overflow checks,
16 codegen units, vendored path dependencies only), contains a function equal to the complete FDE
`0x41abee0..0x41ac402` (1,314 B) in every non-relocation byte: 1,234 of 1,234. Two builds are identical. 20 rel32
fields (80 B) are masked. Their values in `body.bin` belong to one local link and are not compared with a rebuild:
the link orders functions by crate hashes that contain the checkout path (three other paths changed 12, 20 and 20
of the fields and none of the 1,234 bytes). `verify.py` checks what each field reaches on both sides:

- 14 direct calls by probe symbol: rmp `write_array_len` (two instances), rmp-serde `Tuple::serialize_element`
  (two instances), `Tuple::end` (two), rmp `write_uint` (two), the two `EthEventId` serializers,
  `do_reserve_and_handle` and `_Unwind_Resume`. Where the callee is the same instance in both builds
  (`write_array_len`, `Tuple::serialize_element`, `do_reserve_and_handle`) its FDE length is also equal.
- 5 GOT calls hold the jemalloc `sdallocx` symbol and one holds the core add-overflow panic.
- One `lea` loads the panic Location `rmp-serde/src/encode.rs:525:17` on both sides (`buf.elem_count += 1`).

The function is rmp-serde 1.3.0 `MaybeUnknownLengthCompound::serialize_element::<(Time, EthEventId)>`: one row of
the Bridge2 field `dvp` (`VecDeque<(Time, EthEventId)>`). It is registered as `bridge` with dependency
`vendored-crates`, like the other Bridge2 field writers (`0x44f9a70`, `0x44fb690`).

## Observations

- The only callers are two calls inside `0x413b940` (679 B, unregistered), which is called once by the Bridge2 state
  serializer `0x44d2370` for its third field, `dvp`. The two calls are the two halves of the ring buffer (stride 0x50).
- `0x41abee0` has two paths. With a buffered compound (unknown length) it writes into the buffer serializer;
  otherwise into the outer one. In each path the tuple is written with rmp-serde `Tuple`: `serialize_element` for
  the time (out of line, `0x41cfae0` / `0x41cf9b0`, which call the chrono `collect_str` bodies `0x41b0a80` /
  `0x41b0e20`), then the `EthEventId` element inlined: `EthEventId::serialize(OnlyBytes)` (`0x44d3300`) fails, the
  buffered bytes are flushed (`write_array_len`, `write_uint`), and `EthEventId::serialize` runs on the real
  serializer (`0x44d3580`), then `Tuple::end`.
- `0x41ac6a0` (1,314 B) has the same instruction shape but calls `0x38b88b0` (`OraclePxs::serialize`) and
  `0x38b8760` in place of the two `EthEventId` serializers: it is a `(Time, OraclePxs)` row of an oracle snapshot,
  not bridge code, and is not claimed here.

## Inferences (needed for byte equality)

- `Tuple::serialize_element::<NaiveDateTime>` is out of line in the target (4 callers each). The probe gets the same
  by serializing a second stand-in struct (`Fill`: `VecDeque<(NaiveDateTime, u64)>`, `Vec<(NaiveDateTime, String)>`)
  with `to_vec_named`. Without it rustc inlines the time element and the function is a different size. That is a
  build device, not a claim about the node. A filler that also put `EthEventId` in a tuple made that element out of
  line too, unlike the target.
- rmp must be 0.8.14 (the vendored copy); the registry 0.8.15 gave other sizes.
- `EthEventId` is `b, t: u64, e: BridgeEvent, i: u64, h: H256` with primitive-types 0.12.2 `H256`. The two probe
  `EthEventId` serializers are 624 and 1,024 B against 629 and 1,042 B in the target, so they are checked by name
  only. Other Bridge2 field types in `probe/l1` are stand-ins.

## Limits

- Only `0x41abee0` is claimed. Its caller `0x413b940` (and the copies `0x5281fd0`, `0x21fe290`) is not reproduced:
  the probe body is 732 B against 679 B with the same callees and the same buffer setup, differing in register
  allocation and frame size (0xb8 against 0x98). Codegen units 2, 3, 4, 5, 8, 16 and 32 all give 732 B for it; the row writer itself is 1,294 B at 2 and 3 units, 1,470 B at 4 and 1,314 B from 5 up (`offline.log`).

## Reproduce

    python3 research/work-items/RE-011-i3917-bridge-dvp-element/verify.py
    python3 research/work-items/RE-011-i3917-bridge-dvp-element/register.py

`--write` regenerates `records.json` and `body.bin`; without it the run fails on drift outside the 20 field values.
`register.py` pins the
evidence and rewrites the window row; it is idempotent. `offline.log` holds the runs.
