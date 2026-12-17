# RE-012: MessagePack and JSON encoders of the gossip priority auction and its parts

- Component: transport, issue #3911. Target: Linux x86-64 node #115, SHA-256
  a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- 35 complete functions, 20,305 bytes (18,906 raw-equal), match outside the relocation fields of the compiler.
- 21 of them, 14,067 bytes (13,131 raw-equal), are newly registered. The other 14 were registered first by other
  shards: ten by exact-copies-differing-callees.json, with no type, and the four Ipv4Addr copies by
  harness-rematch-02.json. They stay in the replay, but packet.json withholds them from the shard.
- Static analysis and compilation only. The captured binary is never run.

| Type | Functions | Registered here | Bytes each | Component |
| --- | ---: | ---: | ---: | --- |
| GossipPriorityGasAuction, shared writer | 3 | 3 | 992 | transport |
| GossipPriorityGasAuction, owned writer | 3 | 3 | 795 | transport |
| GasAuction, shared writer | 3 | 3 | 782 | dex-registry |
| GasAuction, owned writer | 1 and 2 | 1 and 2 | 947 and 959 | dex-registry |
| BucketGuard, owned writer | 3 | 3 | 521 | foundation |
| NodeIp, owned MessagePack writer | 2 | 0 | 250 | transport |
| Side, JSON and MessagePack | 5 and 3 | 0 and 3 | 217 and 322 | orderbook |
| Unit enum with the names s and v, JSON and MessagePack | 3 and 3 | 0 and 3 | 217 and 322 | action-wire |
| Ipv4Addr (serde_core) | 2 and 2 | 0 and 0 | 1,006 and 995 | dependency |

## Observations

- 0x28b49a0 writes the keys a, cw and pw. It reads an option byte at +0x40 with an address at +0x41, and another pair
  at +0x45 and +0x46. The node-ip variant name is Ip.
- 0x2bad920 writes six keys and reads bucket_guard at +0x10, start_gas_wei at +0x28, end_gas_wei (an option) at +0,
  token at +0x30, initial_gas_to_last_auction_gas_ratio at +0x20 and min_gas at +0x38.
- rustc gives those offsets only if bucket_guard has a niche at least as large as the ratio's. A plain u64 for
  bucket_millis puts the guard at +0x18. With NonZeroU64 for both, every offset agrees.
- token is loaded after the key is written. A bare u64 field is loaded before it; a one-field newtype gives the native order.
- 0x2bad560 calls a field writer that has min_gas built in. The other four pass the key. The first happens when
  every caller in the unit uses that key, so packet.json has two configurations that differ only in the key of
  two stand-in structures (feature same-key).

## Inferences and limits

- The type names come from decoder strings and from earlier packets, except the s and v enum, whose name is not known.
  It is the type of one field of the short-key order record written by 0x54a94c0.
- Root, SideRow, Priced, DutchAuction and OtherAuction in types/src/lib.rs are stand-in callers, not node types. They keep the
  shared helpers out of line. Nothing is claimed for them.
- Fifteen records call rmp or Ipv4Addr helpers whose compiled size differs from the target's. rmp inlines differently
  in each node crate. offline.log lists every callee with both sizes and the window registered at the target address;
  each one has the same role. No size differs for a first-party callee. One of these callees,
  write_uint at 0x3d517e0, has no registered window, nor has the unwinder entry 0x63f0a50.
- 13 of the 21 registered windows reuse the compiled body of an earlier copy. Seven of those call differently compiled helpers of
  another crate (the rule h audit of RE-005-node115-reuse-callee-audit lists them as other callees).
- The indented JSON encoder of NodeIp (0x26a7330, 0x422fb10 and 0x5a2fb10, 806 bytes) is not matched. The rebuild has
  850 bytes: it reloads the indentation after the address call, which the node keeps in a register.
- Unwind tables are not compared, and no gate changes.

## Reproduce

    python3 -B rebuild.py              replay the stored bodies and reject five altered copies
    python3 -B rebuild.py --callees    list the callees
    python3 -B rebuild.py --register   register again after a change of the withheld list
    python3 -B rebuild.py --build DIR  compile both configurations (rustc 1.95.0, vendored crates) and compare

offline.log is the output of these commands.
