# RE-012: node #115 keeps `GossipConfigInner.reserved_peer_ips` as a B-tree set of IPv4 addresses

- Component ID: `node-runtime` (issue #3927, task RE-012). Resolves the container type of
  `reserved_peer_ips` (`Vec` or `BTreeSet`) in the runtime `GossipConfigInner` from its Debug and drop
  code, and records the shapes of the two neighbouring fields that the same formatter exposes.
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: repository `e70bb9264`. New code is MIT; no external or unlicensed
  source was used.
- Claim status: **observation** for the field-to-implementation binding, the delimiters, the B-tree
  node sizes, the element formatters and the Option arms, all re-derived by `verify.py`. **Inference:**
  the Rust type names. `BTreeSet<Ipv4Addr>` follows from a set-shaped Debug, a B-tree teardown whose
  node sizes give 11 four-byte keys and no values, and an element formatter that prints four octets.
  `Ip(..)` entries match the model's file-level `RootNodeIp::Ip(Ipv4Addr)`. The JSON decoder packet
  [RE-012-node115-gossip-config-decoder](../RE-012-node115-gossip-config-decoder/README.md) supports
  both: reserved entries use the IPv4 visitor `0x525f3f0` and the ordered insert `0x51d3ca0`, and root
  entries check the variant name `Ip`.
- Scope included and excluded: included are the struct formatter `0x5656a20..0x5656bee` (field call
  order, struct offsets, `&dyn Debug` vtables), the reserved set formatter `0x5431a50`, its entry loop
  `0x50ee2b0` and element formatter `0x16885f0`, the reserved drop `0x5643c60` and teardown `0x5249e80`,
  the root list formatter `0x5b3e470` and its element formatter `0x5a2d200`, and the count formatter
  `0x564d200`. Excluded are the insertion helper, the decoder, every runtime use of the fields, and
  the B-tree iterator `0x5138db0`.

## Result

| Field (struct offset) | Debug implementation | Shape it shows |
| --- | --- | --- |
| `root_node_ips` (`+0x10`) | vtable `0x64ab550`, fmt `0x5b3e470`, drop `0x563a5b0`, size `0x18` | A list (`[`, `]`) over pointer `+8` and length `+0x10`, stride 4. Each entry goes through vtable `0x64a1650` (fmt `0x5a2d200`), which writes `Ip`, `(`, the field, `)`. |
| `try_new_peers` (`+0x40`) | vtable `0x64ab1f0`, size 1 | a byte |
| `chain` (`+0x42`) | vtable `0x64ab570`, size 1 | a byte |
| `reserved_peer_ips` (`+0x28`) | vtable `0x64ab590`, fmt `0x5431a50`, drop `0x5643c60`, size `0x18` | A set (`{` at `0x46eadb`, `}` at `0x46e84c`) over a B-tree iterator from root `+0`, height `+8` and length `+0x10`. Each element is formatted by `0x16885f0` (via slot `0x64e1068`), which loads a 4-byte value and prints its four octets. The drop tail-calls `0x5249e80`, which frees `0x38`-byte leaves and `0x98`-byte internal nodes, reads the length as a u16 at `+0x36` and the parent index at `+0x34`, and descends through edges at `+0x38`. |
| `n_gossip_peers` (`+0x0`) | vtable `0x64ab5b0`, fmt `0x564d200`, size `0x10`, no drop | An Option: tag dword 1 prints `Some` with the 8-byte payload at `+8`; otherwise `None`. |
| `split_client_blocks` (`+0x41`) | vtable `0x64ab1d0`, passed as `&&bool` | a byte |

A B-tree leaf of `0x38` bytes is parent pointer (8) + 11 keys + parent index (2) + length (2), so a key
is `(0x38 - 12) / 11 = 4` bytes and the values are zero-sized. An internal node adds 12 edges
(`0x38 + 12 * 8 = 0x98`). This is the std `BTreeSet<K>` layout for a 4-byte `K`. The decoder packet
gives the same field address-ordered deduplication. **`reserved_peer_ips` is `BTreeSet<Ipv4Addr>`,
not `Vec`.** This corrects the `Vec<ReservedIp>` wording in
[RE-005-node115-transport-runtime-logic-byte-matches](../RE-005-node115-transport-runtime-logic-byte-matches/README.md)
for #115. That packet is left unchanged.

## Reproduce

```
python3 research/work-items/RE-012-node115-gossip-config-field-types/verify.py        # checks records.json
python3 research/work-items/RE-012-node115-gossip-config-field-types/verify.py --write # regenerates it
(cd research/work-items/RE-012-node115-gossip-config-field-types && sha256sum -c MANIFEST.sha256)
cd src/node-runtime && cargo +1.95.0 test --locked --offline --test gossip_config_field_types
```

`verify.py` loads the ELF helpers from
`../RE-012-node115-startup-join-input-sources/verify.py` only if that file's SHA-256 is
`12fb39c4...cadf07`. It authenticates the target and walks the formatter's straight-line field calls.
For each `DebugStruct::field` call through slot `0x64dfad0` it resolves the name, the struct offset of
the data and its vtable, then checks the pinned implementation bytes and strings. It runs 9 corruption
controls, and each must be rejected for its stated reason:

- the set opening becomes `[`
- the tuple name becomes `IP`
- the set elements go through another slot
- the reserved field is passed with the root vtable
- the reserved data comes from `+0x20`
- the leaf size becomes `0x40`
- the node length is read at `+0x34`
- the list stride becomes 8
- the Option tag is compared with 0

Runtime is about 3 s.

## Evidence

- `verify.py`: needs `capstone`, `tools/fde_extents.py` and the pinned sibling helpers.
- `records.json` (generated): field bindings, implementation byte checks, conclusions and control
  outcomes.
- `MANIFEST.sha256`: sha256 of `README.md`, `verify.py`, `records.json`.

## Implementation and comparison

- `src/node-runtime/src/gossip_config.rs`: `GossipConfigInner.reserved_peer_ips` is now
  `BTreeSet<Ipv4Addr>`, and `for_roots` starts it as an empty set. `gossip_config/file.rs` moves the
  decoded set across unchanged instead of collecting it into a `Vec`.
- The users of the field were updated:
  - the `peer_sync.rs` and `connections.rs` uses still `.iter().copied().collect()`
  - `hl-node` `main.rs`/`offline.rs` still use `.len()`
  - `tests/connection_limits.rs` uses `BTreeSet::from`/`insert`; its duplicate input now collapses,
    which is the #115 behaviour
  - `tests/gossip_candidates.rs` uses `[C].into()`
  - the `tests/visor_read.rs` Debug string now prints `reserved_peer_ips: {}`
  - `hl-node/tests/gossip_checkpoint.rs` uses `Default::default()`
- `src/node-runtime/tests/gossip_config_field_types.rs` reads this packet's `records.json`. It checks
  that:
  - the model prints the six fields in the formatter's order
  - reserved addresses print with the recorded set delimiters, deduplicated and in address order
    (`{9.0.0.7, 10.0.0.2}`)
  - `size_of::<BTreeSet<Ipv4Addr>>()` equals the recorded size, and the recorded leaf and internal
    allocation immediates equal the std node arithmetic for a 4-byte key
  - `RootNodeIp` entries print as the recorded `Ip(..)` tuple inside the recorded list delimiters
  - a list-shaped field does not match the records (negative control)
  - decoded reserved addresses reach the runtime config whole (review fix). The input
    `["10.0.0.2","9.0.0.7","10.0.0.2"]` is given as named and positional JSON and as named and
    positional MessagePack. Each form goes through `into_runtime()` and yields the set
    `{9.0.0.7, 10.0.0.2}`, printed with the recorded delimiters. A startup override file followed
    by a newer file read through `poll_override_at` keeps every distinct address.

    The expectation rests on two earlier packets. Each entry goes through the ordered insert
    `0x51d3ca0` ([decoder packet](../RE-012-node115-gossip-config-decoder/README.md)). The tracker
    stores all `0x48` decoded bytes at `0x57d3148..0x57d3178`
    ([override cadence packet](../RE-012-node115-gossip-override-cadence/README.md)).

    These tests reject two mutations of `file.rs` that the earlier suite let through: keeping only
    the first decoded address, and dropping the set.

## Results and limitations

- Established: the reserved field is a B-tree set of 4-byte keys printed as four octets; the root field is
  a list of 4-byte `Ip(..)` entries; the count field is a 16-byte Option.
- Not changed, recorded divergences of the model's runtime struct from #115 (no behaviour change is
  claimed):
  - The model stores `root_node_ips` as `Vec<Ipv4Addr>`. #115's runtime struct prints each root as
    `Ip(..)`, so it keeps the file-level `RootNodeIp` entries.
  - The model stores `n_gossip_peers` as `usize` with 8 filled in. #115 keeps the `Option` (the decoder
    packet: omission stays distinct from zero) and prints `None`/`Some(n)`.
  - The `tests/visor_read.rs` Debug string therefore matches #115 only in the reserved field. Each of
    these needs its use sites in #115 checked before the model type changes.
  - Resolved later by
    [RE-012-node115-gossip-peer-count-option](../RE-012-node115-gossip-peer-count-option/README.md).
    That packet checked the use sites: startup stores count tag 0, admission alone applies 8, and
    reload moves the Option. The model now stores `Vec<RootNodeIp>` and `Option<usize>`, and the
    `visor_read` string matches all six fields. The two bullets above describe the model at the
    time of this packet.
- Not covered: the element formatter `0x16885f0` is identified by shape (4-byte load, width/precision
  test, four octet pointers), not by a symbol. The B-tree iterator and the insertion helper are cited,
  not re-derived.
