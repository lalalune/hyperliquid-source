# RE-012 · IpOverrides MessagePack byte-sequence decoder (#3918)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Two 334-byte functions, 0x1834fa0 and 0x480d3a0, are the `visit_seq` of the
derived visitor of one record, called with the serde `SeqDeserializer` over the
bytes of a MessagePack `bin` value (rmp-serde 1.3.0 `any_inner` without
`allow_bytes`). This packet rebuilds that function from source and registers
both copies. They were allocated to the evm part list by address only; the
owner is node-runtime.

## Observations (static reads of #115, logged in offline.log)

* 0x1834fa0 is called once, from 0x1bb2790 (5,283 B); 0x480d3a0 once, from
  0x49eea80 (5,283 B).
* 0x1bb2790 also calls the field visitor 0x1839920, whose only keys are
  `enabled` (7 bytes) and `ip_to_override_index` (20 bytes).
* The two error helpers each copy calls have the `expecting` texts
  `a boolean` and `a map or a sequence of tuples`: field 0 is a `bool`, field
  1 the `L1Map` (an enum of a ring and a tree, four words, with an empty ring
  as default).
* A missing element leaves `false` and an empty `L1Map`: both fields are
  `#[serde(default)]`.

## Reconstruction

`harness/src/main.rs`: `IpOverrides { enabled: bool, ip_to_override_index:
L1Map<Ipv4Addr, usize> }` with the `L1Map` model of RE-011-alt-evm-decoders,
read by `rmp_serde::from_slice`. The key type `Ipv4Addr` and value `usize`
follow RE-012-node115-file-mod-time-tracker; they do not enter the bytes of this
function, which only calls `visit_u8` of the map visitor.

`F1`, `F2` and `F3` are stand-in records that are never credited. They give
`BoolVisitor::visit_u8::<rmp_serde::decode::Error>` more users, so it stays
out of line as at 0x26329b0 (114 B in both builds). Without them the visitor
inlines it and is 433 bytes (negative control in offline.log).

## Result

`run.py --write` selects 2 windows, 668 bytes, both `node-runtime`, from one
compiled body: 638 bytes raw-equal; the remaining bytes are the four
relocated fields (two direct calls, one GOT call, one panic location).
The callees of 0x480d3a0 (0x5897190, 0x586a260) are other addresses than
those of 0x1834fa0 (0x2726170, 0x26329b0), with the same sizes and the same
`expecting` texts; the relocated fields are masked, not linked.

## Replay from the repository root

```sh
p=research/work-items/RE-012-node115-ip-overrides-bytes-seq
python3 $p/run.py --build $TMPDIR/ipb
python3 $p/run.py --verify --rebuild $TMPDIR/ipb/release/deps
python3 -B -m unittest -v tests/test_ip_overrides_bytes_seq_115.py
```

No captured program is executed. No gate changes.
