# RE-012 #3927 · Gossip configuration, heartbeat jailing and multi-signature JSON readers

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Question

Which Rust types give the unmatched `serde_json` readers of the third reader
crate of #115 (0x525xxxx to 0x526xxxx), and does ordinary derived code compile
to the same functions?

## Result

[Independent Rust](src/main.rs) on the vendored serde 1.0.229 and serde_json
1.0.154 gives six complete functions, 9,919 bytes. All 9,019 bytes outside
relocation fields agree. So do the exception tables and the frame records.

| Address | Bytes | Function |
| --- | ---: | --- |
| 0x5261d90 | 5,670 | `deserialize_struct` of `GossipConfigInner` |
| 0x5257e30 | 396 | `from_trait::<GossipConfigInner>`, its caller |
| 0x525e6a0 | 752 | `deserialize_seq` of `BTreeSet<Ipv4Addr>`, for `reserved_peer_ips` |
| 0x5265790 | 2,087 | `deserialize_struct` of `HeartbeatJailingConfig` |
| 0x5258e50 | 507 | `from_trait::<Option<MultiSigSigners>>` |
| 0x1d73960 | 507 | The same in the first reader crate |

The packet registers five of them, 9,523 bytes. 0x5257e30 was registered first by
another packet and is compared here without a second claim.

Observations, all compared as constants, order or control flow of the target:

* `GossipConfigInner` has `root_node_ips`, `try_new_peers`, `chain`,
  `reserved_peer_ips`, `n_gossip_peers` and `split_client_blocks`. The first
  three are required. The others have a default, also in the list form.
* `chain` is `Local`, `Sandbox`, `Testnet` or `Mainnet`, in that order. A root
  node is `Ip` with an IPv4 address.
* `HeartbeatJailingConfig` has `dry_run`, true if absent, and
  `latency_ema_jail_threshold`, 0.15 if absent. The threshold must be finite
  and not negative, or else `invalid Duration`.

Inferences: the names of the Rust types `RootNodeIp`, `Chain` and `Duration`.
The struct names are written by the visitors, but nothing compared here writes
these three. A default on the struct or on each field gives the same code.

Unknown: the types of `MultiSigSigners`. `from_trait` only fixes that it is
optional, how large it is, and that it owns a B-tree set and one more word. Its
own reader (0x526c4b0) is registered elsewhere and is not claimed here.

## Method

[build.sh](build.sh) compiles the source twice, as gossip and as small readers.
Nothing is linked or run. [replay.py](replay.py) uses the comparison of
[RE-002-node115-elf-json-struct-readers](../RE-002-node115-elf-json-struct-readers/README.md):
strings, switch tables, vtables and panic locations are read through the
operands of the target. Each callee must have one address for each reader crate,
and the readers must call each other. Eleven functions of other packets are compared
again without a claim, because they state the types of the fields.

read.rs line 570 of the target is line 597 in 1.0.154. This is the known
release difference (`RE-002-node115-deps-wave-json-version`).

The number of codegen units decides what the compiler inlines. Eight
were used. With 16 units `GossipConfigInner` has 6,254 bytes and is rejected. A
second struct reader, `io::Error` drop, ignored value and error constructor calls are
in the source because the node has more users of those functions too.

## Commands

```sh
P=research/work-items/RE-012-node115-third-json-readers
python3 -B $P/replay.py                     # offline, from records.json
bash $P/build.sh work/a && bash $P/build.sh work/b
python3 -B $P/replay.py work/a work/b
python3 tools/run_tests.py --only tests/test_third_json_readers_115.py
```

## Limits

Relocated functions only: no linked node, no equality of the whole crate. The
six functions are derived or library code, and no caller is claimed.
