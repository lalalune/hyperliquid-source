# RE-002 #3929 | Gossip IpOverrides map: MessagePack sequence of (NodeIp, usize)

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only: the captured program is read, never run. No gate change.

Result: the 1,937-byte rmp-serde `collect_seq` FDE at 0x2244970..0x2245101 matches a rebuild. All 1,829 literal
bytes are equal (1,844 raw-equal bytes, relocation fields included). Of the 27 references, 22 name the same thing in the node.
3 name the same function in another copy of the program (btree `Iter::next` 0x2387d40, `do_reserve_and_handle` 0x231e050 twice),
and 2 are open (`_Unwind_Resume` through the GOT). None differ.

| Target (end exclusive) | Bytes | Caller in #115 | Registered as |
| --- | ---: | --- | --- |
| 0x2244970..0x2245101 | 1,937 | IpOverrides writer 0x2accb90, call at 0x2accdb6 | node115-ip-overrides-seq-2244970 (new) |

The code is a published-crate instance (rmp-serde 1.3.0 `Serializer::collect_seq`). It carries the dependency tag vendored-crates
under the component of its caller (node-runtime), and is not first-party credit.

## Observations (#115)

- 0x2accb90 (registered, RE-001-foundation-ip-load-2c7e4d0) writes IpOverrides and calls 0x2244970 once for its map field.
- 0x2244970 writes each element as a two-element array. The key is written as a one-entry map whose key is the string `Ip` (write_map_len,
  write_str with the literal at 0x5f3ede), followed by the Ipv4Addr writer 0x25bd680. The buffered path calls the NodeIp writer 0x26a7700 out of line.
  That is the derive of `enum NodeIp { Ip(Ipv4Addr) }` (serialize_newtype_variant), the type already used for
  validator profiles. The value goes through the out-of-line `Tuple::serialize_element` instances 0x22944d0 and 0x2295730.
  These are the unsigned-integer instances (write_array_len plus write_uint), shared with six and one other callers.

## Method (inferences that the build confirms)

[build.sh](build.sh) builds the committed harness of RE-002-node115-state-sequence-writers in its `state` mode (ThinLTO, 6 codegen
units of the harness crate, the `UnknownLengthCompound::from` inline hint of that packet). It adds [ip.rs](ip.rs):

    pub struct IpOverrides { enabled: bool, ip_to_override_index: L1Map<NodeIp, usize> }  // both skipped when default
    pub struct UsizeRows { rows: L1Map<u64, usize> }                                       // second (_, usize) sequence

Both are saved through the harness's single `fu::write_value` route. The IpOverrides model of RE-001-foundation-ip-load-2c7e4d0
(keys `Ipv4Addr`) cannot be the type: #115 writes the `Ip` variant key.

Control (offline.log): without `UsizeRows` (`NO_SIBLING=1`) the element writer for usize is inlined into its only caller. The
NodeIp collector is then 1,494 bytes with two direct write_uint calls, instead of 1,937 bytes with none.

## Assumptions and gaps

- Type and field names come from the registered IpOverrides writer. `UsizeRows` is a stand-in for whichever node types share the
  usize element writers; which ones they are is not established.
- Exception tables are not compared.
- The scan also reports 0x4498c50, 0x460c480, 0x5013e50 and 0x5064030 with differing references. They are not part of this packet.

## Replay

```sh
p=research/work-items/RE-002-node115-ip-overrides-node-ip-seq
python3 $p/census.py                                   # rechecks the stored record against the captured node
bash $p/build.sh work/ipo-6 6 && python3 $p/census.py --scan work/ipo-6 state 6
python3 $p/census.py --select work/ipo-6.pkl
python3 $p/census.py --sizes work/ipo-6
NO_SIBLING=1 bash $p/build.sh work/ipo-6-nosib 6 && python3 $p/census.py --sizes work/ipo-6-nosib
```

Dependencies are those of RE-002-node115-state-sequence-writers (vendored crates under `src/`, locked registry crates). New code is MIT.
