# RE-012 | Project stake history for gossip execution state

Component node-runtime, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `043140db1f03cf49f10d462436a5f385ad28abb3` with working
files hashed in [validation.txt](validation.txt). This covers the conversion
previously represented by tokens at the [checkpoint](../RE-012-node115-gossip-execution-startup/README.md)
and [post-apply](../RE-012-node115-gossip-replay-state/README.md) boundaries.
The question is which two collections the NV history receives from one
live stake payload, including empty input and arithmetic failure.

## Observations

All code addresses are ELF VAs. [Records](records.json) retain file offsets,
FDE end addresses, SHA-256 values, instructions and visit flags. Slot
0x64e74f0 resolves to 0x4dff980. Loads at 0x2af6adb and 0x2af6c2f
feed the calls at 0x2af6bb9 and 0x2af6d00. At 0x4dfed81 the same slot
feeds 0x4dfee85. Both walkers omit a payload whose word at +0x28 is zero.
In the callee, RDI is the 56-byte result, RSI the chain tag, RDX the
payload after the round word and RCX the lookup context. The checkpoint
context starts at +0xd88 and the expanded context at +0x18f8.

| Address | Observation |
| --- | --- |
| 0x4dff9a1 | Slot 0x64e8d08 calls 0x4224b30 with the payload and tag in RSI and RDX. |
| 0x4224b4e, 0x4224ca0 | Tag 3 uses 0x64fdb90 with five keys. Tags 1 and 2 use the four-key sets through 0x46f3fc0. Tag 0 reaches the invalid chain diagnostic. |
| 0x4224bb6, 0x3d70a50 | Payload +0x10 is a ring of 40-byte rows or a tree tagged by bit 63 alone. Use the first u64 of the value, at ring row +0x18. Tree values start at the node base with stride 16 and keys at +0xb8. Parent pointer at +0xb0, length at +0x196. |
| 0x4225774 | Up to 20 rows use the small sort. Larger fixtures also exercise the indirect sort. Group keys precede the others. Within either class rank by descending unsigned weight, then ascending 20-byte key. |
| 0x4224d17, 0x4224d7a | A present limit at +8 takes the first accepted rows. Absent means u64::MAX. Rejected rows do not consume the limit. |
| 0x3d5d540 | Require a hit in context +0xd0. A group key or a zero threshold at +0x308 skips the nested lookup. Otherwise require the value at context +0xf0 indexed twice by the raw key to meet the threshold. Equality passes at 0x3d5d8c2. |
| 0x4224d84 | If no accepted weight is positive, give each accepted group key weight one. |
| 0x4225039, 0x422529c | Checked u64 sum, then floor of weight times 1000 divided by the sum, in ascending raw key order. A sum overflow preserves every weight. Product overflow leaves the scaled prefix and preserves the failing and remaining values. Either failure skips the bonus. |
| 0x42253c6..0x4225411, 0x42254c4..0x42254ff | Let T be the scaled sum, H the scaled group sum, L the largest scaled group weight or zero. Subtract 3H from 3L + 2T. Underflow skips the bonus. Otherwise add one to the difference and divide by the group size minus three, rounding upward. |
| 0x4225530..0x4225739 | Add this bonus to every group key, inserting missing ones even after a zero limit. An empty selection takes this path with T, H and L zero. A nonempty all-zero map after the unit adjustment skips it. |

At 0x42254aa the remap via 0x3bcb9a0 and 0x3dbfff0 uses the 20 bytes
at signer value +0x3c. A missing signer leaves the raw address intact.
The final map retains the last weight for a repeated destination in raw
key order. 0x4dffa2e and 0x4dffa3b collect and order the result.
0x4dc023e compares the distinct count to 64. At most 64 rows give a
ring with head zero and 32-byte elements. Larger outputs use a tree.

Independently, 0x4dffa40 loads the payload +0x30 set. 0x451f060 uses
0x37bf830 to resolve its keys, again preserving misses. The ordered
distinct set at output +0x20 and its count at +0x30 can therefore
include validators omitted from the weights.

## Implementation and reproduction

The Rust names for the group, delegation amounts and validator set are
inferred from their uses. In node-runtime, peer_sync/stake.rs accepts the
logical map and the diagonal of the delegation map. It shares the execution
key selection in home_node.rs with peer_sync/execution.rs. The four-key
home-node exemption stays separate. The existing node115-stake-predicate
dependency is used directly for its ring row type. Each affected lockfile
adds one dependency edge. The runtime test in tests/nv_execution/publisher.rs
compares all logical outputs. The hl-node test in tests/gossip_execution.rs
checks the proposer change after a new projected row and an omitted empty row.

From the repository root on Linux x86-64 run

```sh
python3 -B research/work-items/RE-012-node115-gossip-stake-projection/verify.py
cargo +1.95.0 test --locked --offline --manifest-path src/node-runtime/Cargo.toml --test nv_execution --test home_node
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test gossip_execution
(cd research/work-items/RE-012-node115-gossip-stake-projection && sha256sum -c MANIFEST.sha256)
```

## Evidence

- Change types: non-ui
- Test results: [Offline log](validation.txt) gives versions, commands, hashes and outcomes. Both ThinLTO builds give the same object and linked test binaries. The lib.rmeta members and archives differ. The earlier repository-wide run had 55 failing files and a stale catalogue. Focused checks and the subsequent catalogue check passed.
- Proof of change: [333 input and output pairs](cases.jsonl) cover an invalid chain and 332 projections, including 108 tree sources, 306 ring and 26 tree outputs, 4,752 weights and 1,892 member keys. Six products overflow after an updated prefix. Nine totals overflow. The [verifier](verify.py) compares the interpreted results with independent integer calculations. Ten one-byte changes in scratch memory alter results. The raw original and changed values are in the controls section of [records.json](records.json).
- Runtime logs: [Validation](validation.txt) and [instruction observations](records.json) cover the offline checks only. No captured artifact was executed.

## Limits

The interpreter uses synthetic initialized maps, lazy globals built by
the interpreted initializers, allocator, copy, comparison and diagnostic
boundaries. An initial tree fixture placed the parent at zero and shifted
each weight by eight bytes. It misread the second weight and failed the
parent walk at 0x37c300d. The corrected offsets above follow 0x37c2ff0
and 0x37c30c1. The signer tree and input validator set use at most one
leaf. The nested map has at most one inner key per outer key. Logical
results exclude spare capacity and ownership metadata. No ABI, relocation
closure, rebuilt target bytes, normalization masks or progress gate are
claimed. Checkpoint decoding, concurrent state access and the additional
message fields on the zero-flag path of 0x4dfe6d0 remain separate. The
next question is what that path publishes alongside the histories.
