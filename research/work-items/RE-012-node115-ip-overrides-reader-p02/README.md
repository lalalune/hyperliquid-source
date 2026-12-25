# RE-012 · IpOverrides MessagePack record reader (rmp `any_inner`) (#3906)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Two 5,283-byte functions, 0x1bb2790 and 0x49eea80, are rmp-serde 1.3.0
`Deserializer<ReadRefReader<[u8]>>::any_inner` for the derived visitor of the
gossip priority override record `IpOverrides`. This packet rebuilds that
function from source and registers both copies under `node-runtime`. They were
on the foundation part list (foundation-p02) by address only.

## Observations (static reads of #115; `callees.py` output in offline.log)

* Each copy calls the field and record visitor helpers of `IpOverrides` and the
  `L1Map<Ipv4Addr, usize>` reader (2,073 B at 0x1ab1270 and 0x4ba7260); the
  record `visit_seq` over a byte sequence (0x1834fa0 and 0x480d3a0) and the
  byte-key field visitor 0x1839920 (keys `enabled`, `ip_to_override_index`) are
  registered by RE-012-node115-ip-overrides-bytes-seq and
  RE-001-node115-gossip-priority-keys.
* Both copies call the same three `any_num` instances through GOT slots
  (0x64e2590 -> 0x3482410, 0x64e4698 -> 0x4c25640, 0x64e46a0 -> 0x4c23f00),
  while their other Rust callees are direct calls to copies near the caller.
* The two copies are equal outside relocation fields (one compiled body).

## Reconstruction

`harness/` is the IpOverrides model of RE-012-node115-ip-overrides-bytes-seq
(`IpOverrides { enabled: bool, ip_to_override_index: L1Map<Ipv4Addr, usize> }`,
both `#[serde(default)]`), split into a library crate and a binary crate, plus
two stand-in users: `skip_seq` (gives `any_inner::<IgnoredAny>` a second
`allow_bytes` value, so it stays a 1,553 B out-of-line body as at 0x19ccaf0) and
`collect_rows` (a second owner of `BTreeMap<Ipv4Addr, usize>`, so its 845 B
destructor stays out of line as at 0x2476790). `F1`..`F3` are stand-in records
that are never credited.

Build device: thin LTO with `-C llvm-args=-import-instr-limit=70`, the setting
RE-002-node115-vendored-p16-bytebuf-visitor uses for rmp `any_inner`. The
library/binary split makes the three `any_num` calls GOT calls as in #115. This
reproduces the bytes; it is not a claim about which crate of the node holds the
reader or about the flags the node was built with.

## Result (offline.log)

* Packet build: the reader is 5,283 B. `run.py --write` selects 2 windows,
  10,566 bytes, `node-runtime`, from one compiled body; 9,949 bytes are
  raw-equal and the rest are relocation fields (21 GOT calls, 32 direct calls,
  3 jump tables, 18 relocated data operands, 6 constants, 1 PLT or data).
* Callees (`callees.py`): 48 of 54 callee rows have the #115 FDE length equal to
  the harness symbol size. The other six: `_rjem_sdallocx` (C, not in the Rust
  objects; one row per copy) and two `any_num` instances reached through the
  GOT (BoolVisitor: #115 697 B, ours 692 B; record `__Visitor`: #115 711 B,
  ours 714 B; one row per copy). Those callees are registered by other packets
  and are not claimed here. The relocated fields are masked, not linked.
* Negative control (same source, no `-import-instr-limit=70`): the reader is
  5,782 B and the saved windows do not reproduce.

## Replay from the repository root

```sh
bash research/work-items/RE-012-node115-ip-overrides-reader-p02/rebuild.sh $TMPDIR/ipr
python3 -B -m unittest -v tests/test_ip_overrides_reader_p02_115.py
```

No captured program is executed. No gate changes.
