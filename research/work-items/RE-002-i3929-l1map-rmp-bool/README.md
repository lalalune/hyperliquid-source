# RE-002 #3929: rmp-serde L1Map writer with bool values (#115)

2 complete functions of node #115 (1,550 bytes) are equal, outside their relocation fields, to
functions compiled from the published rmp-serde 1.3.0 source:

- `0x4179530`, 1,260 bytes: `<&mut Serializer<W, C> as Serializer>::collect_seq` with `W = &mut Vec<u8>`
  over L1Map pairs of a `u64` key and a `bool` value (16-byte pairs, value at offset 8). It loads the
  panic location `/home/ubuntu/hl/code_Mainnet/z_vendor/rmp-serde/src/encode.rs:525:17`.
- `0x520cef0`, 290 bytes: a `SerializeStruct::serialize_field` of rmp-serde.

The value type follows from the element helper `0x41d10b0`, which the target calls with the value
byte and which writes `0xc2 | value`, the MessagePack `false`/`true` marker.

## Method

1. `harness/` is the `ring_c` family of `RE-002-i3929-l1map-rmp-sequences` with its cases replaced
   by `case_fl::<u64, bool>` and `case_fl::<String, bool>`, and `Mk` impls for `bool` and `String` in
   `lib`. Built with rustc 1.95.0, opt-level 3, overflow checks and thin LTO (`build.sh`).
2. `census.py --generate` compares every compiled function with every #115 function of the same
   size that no other window covers. A match needs a complete FDE and equality of every byte
   outside the relocation fields. Two clean builds give the same result.
3. The operand step of the other packets predicts operands only from other matched functions that
   name the same symbol. Here no such function exists, so all 24 relocated operands stay masked.
   1,462 of 1,550 bytes are raw-equal.

## Limits

- Nothing is linked, and no operand is checked.
- The key and value are stand-ins chosen by layout and by the helper; the Hyperliquid type is not named.
- The `String, bool` case was meant for `0x418f640`, which `RE-002-node115-vendored-p20-rmp-containers`
  registered first.
- Exception tables (LSDA) are not compared.

`offline.log` has the commands and their output. The test is `tests/test_dep_rmp_l1map_bool_115.py`.
