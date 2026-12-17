# RE-008 · #3926 · Peer address filter

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
How does `node/src/consensus/node_ips.rs` drop peer addresses the firewall rejects, and
when does it warn? What source compiles to that?

## Evidence

Change types: non-ui

Test results: [Offline log](validation.txt) has the two-build comparison with
2,697 corruption controls and the crate tests. Repository checks run separately.

Proof of change: [Functions](source/node.rs) with [the types they use](source/rules.rs),
[comparison](records.json), [unlinked bodies](rebuilt.hex).

Runtime logs: [Rust tests and static ELF comparison](validation.txt).
No captured execution, private keys, chain data or networking.

## Findings

Two whole #115 FDEs, 2,697 bytes, are equal outside relocation fields and equal
in full after S + A - P.

| Function | Bytes |
|---|---:|
| 0x5b2b150, filter the peer addresses | 779 |
| 0x5b7bc60, collect the addresses the firewall lets through | 1,918 |

- The collector is the library's `Vec::from_iter` over a filtered map iterator. Each entry is
  a 20-byte address and four more bytes, checked one at a time in a lock scope named
  `firewall_filtered_check_is_blocked`. An entry stays if the scope returns false.
- The map is then rebuilt with the [constructor](../RE-008-node115-consensus-identity-batch-25/README.md)
  from batch 25. The other 72 bytes of the state are moved unchanged.
- The flag the scope receives is true only if the second argument is 3.
- One warning is logged if the caller asks for it, that flag is true and the list of missing
  addresses is not empty: `Node IPs missing in {}, defaulting to untrusted: {:#?}. Update this
  file ASAP to avoid excessive timeouts and potential jailing.` The file name comes from a
  second scope, `firewall_filtered_get_fln`.
- An [earlier packet](../RE-001-node115-node-ip-filter/README.md) described this flow from
  disassembly. The compiled source agrees with it.

The verifier also compares both scope names, the whole message template and the three source
locations, lines 58, 77 and 79 of `node_ips.rs`.

## Limits

- What each firewall result means is **not shown here**. The decision runs inside the lock
  scope (0x4f2c470, 0x4fbf270), which is a stand-in. The model's rule comes from the earlier packet.
- The lookups, the log sink and the three trees after the map are stand-ins. Only their
  arguments, sizes and addresses are compared.
- The collector matches only if it shares a codegen unit with its filter closure and the lock
  scope has a second user. The model gets this from six units and the helpers `walk` and
  `admits`. They are scaffolding and not findings about the node's source. With 16 units, or
  without `admits`, the collector differs, which the verifier checks.
- Source locations are checked in #115. The model is another file, so its own differ.
- Names and the type `Ipv4Addr` are inferred. Unwind tables were not compared.

## Reproduce from repository root

```bash
P=research/work-items/RE-008-node115-consensus-identity-batch-26
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
```
