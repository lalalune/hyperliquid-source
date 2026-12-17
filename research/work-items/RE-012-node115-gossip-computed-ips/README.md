# RE-012 | Derive the computed IP view and apply the firewall map

Component node-runtime, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` with the working
sources hashed in [validation.txt](validation.txt). This closes the
candidate-building and rule-lookup questions left by the
[computed-IP refresh](../RE-005-node115-computed-ip-refresh/README.md)
and [filter](../RE-001-node115-node-ip-filter/README.md) studies.
The [post-apply execution publication](../RE-012-node115-gossip-validator-publication/README.md)
has a local-identity path through these helpers.

## Call and state evidence

All addresses below are ELF VAs. [Instruction records](records.json)
retain target bytes, FDE hashes and file offsets, selected caller context,
relative bindings and visitation for interpreted paths. The calls at
0x2af7272 and 0x4dfe807 resolve through 0x64e5bf0 to 0x5b2aa70.
The following calls at 0x2af728c and 0x4dfe821 use 0x64e7408 for
0x5b2b150. The builder receives destination, chain, context C and
an optional local identity. C is the base of a stake payload and
also the location context passed to the [weight projector](../RE-012-node115-gossip-stake-projection/README.md).

1. 0x5b2aaa5 projects C through 0x4224b30. 0x5345da0 collects the
   resulting signer keys. 0x5b2abf4 sets a budget of two for 0x543d120.
   This walk starts at the back of the history at C+48. The decrement
   at 0x543d240 precedes the same projection on each row. A row with
   zero weights consumes one of the two slots. 0x543d2b0 inserts the
   projected keys into the same set. The numerical weights need not
   be positive for a key to participate.
2. 0x5b2ac20 selects the four main keys and 0x451d7f0 resolves the
   available signers. The fifth Mainnet stake key does not join this
   group merely because it appears in the weight calculation. A present
   identity is compared to these signer values. The result determines
   the direction of IP translation.
3. 0x543f480 walks C+d0. Each profile contributes the IPv4 octets at
   value +38 and signer bytes at +3c only if the signer belongs to the
   accumulated set. These are 112-byte ring rows with values at +18,
   or tree entries with 88-byte values. 0x5ab7c60 translates before
   the ordered rebuild through 0x4dbfa80. Repeated destination signers
   keep the last matching profile in ascending raw-key order.
4. The result contains the signer-to-IP map at +00, C+180 addresses at
   +20, resolved main signers at +38 and the C+2f0 set at +50.
   Exclusions at +20 do not erase entries from the IP map in this builder.
   0x5b2b150 filters only the first container and moves the whole
   104-byte view at 0x5b2b371.

## Translation, lookup and reporting

The initialized table at 0x64fdf90 has eight pairs from 0x5b09ce0.
The verifier interprets its initializer separately and records the
64-byte table digest. The Rust interface accepts the ordered pairs as
input. [Fixtures](cases.jsonl) substitute synthetic pairs. Neither the
test nor the implementation contacts any address.

0x5ab7c96 selects the first matching public counterpart for a private
address if the identity is absent or outside the main signers. For a
local main signer the search instead maps a non-private address back
to the first matching private counterpart. A miss preserves the supplied
address. The three tested ranges are 10/8, 172.16/12 and 192.168/16.
The fixtures include both sides of the 172.16/12 boundary, adjacent
192.168/16 boundaries, zero, loopback and link-local addresses.

0x4fbf446 calls 0x4d56a00 through 0x64eb298. Ring rule rows are 40 bytes,
IP at +00, value at +08. Tree keys begin at node +168 and the 32-byte
values begin at +00. Both use value byte +18. The direct lookup wins.
For a private address with a matching pair, a public rule can supply
an otherwise missing result. The filter still stores the queried IP.
At 0x4d56c91 only code 2 allows this substitution. The following labels
are inferred from the byte operations and retention results.

| Stored byte | Query result | Retained on tags 1 and 2 | Retained on tag 3 |
| --- | ---: | --- | --- |
| 1 | 0 | yes | yes |
| 0 | 1 | no | no |
| no rule | 2 | yes | no |

The side vector records every code-2 pair. A report requires all three
conditions at 0x5b2b24e..0x5b2b268, namely the incoming report byte,
tag 3 and a nonempty vector. The Rust filter returns the report entries
when that branch fires. It leaves reporting to the caller.

## Reproduction

```sh
python3 -B research/work-items/RE-012-node115-gossip-computed-ips/verify.py
cargo +1.95.0 test --locked --offline --manifest-path src/node-runtime/Cargo.toml --test nv_execution
(cd research/work-items/RE-012-node115-gossip-computed-ips && sha256sum -c MANIFEST.sha256)
```

## Evidence

- Change types: non-ui
- Test results: [Validation log](validation.txt) records commands, versions, hashes, focused Rust and Python checks and the earlier failing full-suite run. The two independent release builds give identical Rust objects and linked tests. Archive metadata and archive hashes differ.
- Proof of change: peer_sync/ips.rs shares the weight projection in peer_sync/stake.rs and main signer resolution in home_node.rs. The Rust tests compare 204 candidates, 1,795 queries (1,190 allows, 118 blocks, 487 misses), 1,521 retained addresses and 34 reports. The candidate and retained maps include both sides of the 64-entry storage limit. [Fixtures](cases.jsonl) include 321 translations, 212 duplicate destinations and 14 successful rule fallbacks.
- Runtime logs: [Offline checks](validation.txt) and [records](records.json) include nine single-byte scratch changes with original and changed outputs. No captured executable was run.

## Remaining boundaries

The evaluator uses initialized synthetic state, the uncontended reader
path, memory primitives, a clock boundary and the inherited allocator.
Reporting stops at the formatting boundary. The signer and rule tree
inputs use single leaves, histories use rings, and the IP fixtures set
the self-delegation threshold to zero. Separate projection tests cover
nonzero thresholds. Rust expects the profile IP and signer columns
from the same state and valid logical maps. No integration of the
embedded endpoint table, lazy initialization races, full dynamic
tracing, unwinding, native layout matching or binary equivalence is
claimed. No normalization or progress gate. The next question is the
refresh timer and how filtered candidates replace the view before the
post-apply message is sent.
