# RE-012 | Additional fields in the post-apply execution message

Node runtime and gossip, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `043140db1f03cf49f10d462436a5f385ad28abb3` with local sources
hashed in [validation.txt](validation.txt). The question is how the local
identity and expanded state affect the fields outside the two histories
of the [replay publisher](../RE-012-node115-gossip-replay-state/README.md).
The [tree cursor](../RE-017-abci-tree-cursor-115/README.md) and
[adjacent compaction](../RE-001-node115-adjacent-key-last/README.md)
studies give the earlier collection boundaries.

## Native observations

Addresses use ELF virtual coordinates. [Records](records.json) give FDE
hashes and offsets, native bytes, instruction text and visited flags.
The source Locations in 0x4dfe6d0 identify node/src/consensus/execution_state.rs
lines 128, 138, 139, 153 and 154. S denotes the expanded object reached
through RSI. The constructor at 0x4dfe550 sets owner +0x260 to zero and
copies 20 bytes to +0x261. The NV path at 0x2cc24aa stores one instead.
The zero arm has an earlier computed-IP refresh. The local fixture bypasses
that refresh at two explicit sites, retaining the address load and copies.

| Message offset | Source and observed operation |
| --- | --- |
| +00, +18 | Reverse histories as in the publisher study. The fixture now traverses the real [stake projection](../RE-012-node115-gossip-stake-projection/README.md) through 0x64e74f0. |
| +30 | Absent sentinel 0x8000000000000001 for owner byte one. Byte zero projects S+19a8 using the copied address. An empty result still has a present descriptor. |
| +50 | 0x57e71b0 copies the set at S+1be8 via 0x522d980, with an explicit empty branch. |
| +68 | 0x451d9a0 collects distinct 20-byte signer values from S+19c8. 0x3dc9f31 reads value +3c. 0x5348950 uses 0x5b8df90 to omit signers in S+1a78, including first and subsequent matches at 0x5b8e087 and 0x5b8e269. |
| +80, +88 | 0x57e7365 and 0x57e7369 copy S+10 as u64 and S+4998 as a byte. |
| +90 | 0x4dff222 copies S+30 as the execution word. |
| +98 | The excluded set itself, collected at 0x4dfef58 from S+1a78 before the keyed branch. |

0x4dff632 moves the trailing 168 bytes. The first eight bytes travel
separately. The whole 176-byte value is observed after a push and pop
or at the closed-channel drop call. The schedule swap and both cutoff
changes precede either observation.

## Keyed projection

At 0x4dff081 the outer source is a ring of 64-byte rows or a tree. For
each outer address, 0x5ba4680 supplies the nested descriptor to 0x53d78c0.
The latter selects **one** inner lookup. The choice depends on physical
layout even before the local address is compared.

* In a nonempty contiguous ring the halving loop at 0x53d7960 reaches
  the last live index. For a split ring 0x53d794f instead takes the
  length of the first slice as the index. Thus the second slice contributes
  its first element, even when more follow. An empty ring gives a miss.
* The tree test at 0x53d78ef uses the first descriptor in the first
  nonempty node seen from the root along left edges. The fixture covers
  an empty tree and nonempty roots. Rust receives that node's live values.
* Search the selected map for the copied address. A ring hit at
  0x53d7ab7 supplies the pointer at row +14. A tree hit uses the value
  array starting at +e4 with 12-byte stride. The outer address remains
  the result key. A miss skips this row.

0x4d55e98 compacts sorted hits. Small duplicate controls retain the last
hit, even when its value starts with zero. In sorted key order 0x5ba41c0
stops at the first zero dword at 0x5ba42bc or 0x5ba4556. It copies the
nonzero dword and eight further bytes for each preceding key. The map at
0x4dff177 uses a ring through 64 retained keys and a tree above 64. The
intermediate map can be a tree while this final map is a ring. On valid
unique source keys Rust uses ordered insertion and emits the prefix via
the existing L1Map. The copied eight-byte tail is opaque.

## Reproduction

```sh
python3 -B research/work-items/RE-012-node115-gossip-validator-publication/verify.py
cargo +1.95.0 test --locked --offline --manifest-path src/node-runtime/Cargo.toml --test nv_execution
(cd research/work-items/RE-012-node115-gossip-validator-publication && sha256sum -c MANIFEST.sha256)
```

## Evidence

- Change types: non-ui
- Test results: [Build and check log](validation.txt) records the Linux tool versions, commands and outcomes. Two independent release objects and both pairs of linked tests agree. Library metadata and archives differ. The earlier full repository run failed 55 test files and its catalogue check.
- Proof of change: peer_sync/publication.rs extends the publisher in node-runtime. [162 synthetic messages](cases.jsonl) include 110 deliveries and 52 closed sends, 13 absent maps, 142 small and seven large maps. The tests compare 1,468 keyed values, 1,051 filtered signers, 1,077 exclusions and 1,122 other addresses. In 30 cases the first hit stops collection and in 53 a later hit does. Nine scratch mutations change results.
- Runtime logs: [Raw native observations and controls](records.json), [inputs and outputs](cases.jsonl) and [offline validation](validation.txt). No captured artifact was launched.

## Limits

The first independent expectation used the five-key stake bonus for every
chain. The four-key projection returned 2,001 instead of 1,001, consistent
with the group-size denominator at 0x42254d1. The corrected calculation
uses the interpreted group size. Interpretation assumes valid synthetic
containers and ordinary memory primitives, allocator, clock and diagnostic
boundaries inherited from the earlier packets. It stops at the timing block.
The outer source and nested search trees use single leaves. Larger
intermediate and output trees and two-level address sets are traversed.
The tests use small duplicate controls and unique large inputs. They do
not establish arbitrary malformed layouts, real-state reachability of
zero rows, timing, concurrent access, unwind behavior, or the meanings of
the two additional scalar fields. No native ABI, code matching, address
normalization or progress gate is claimed. The next question is how the
computed-IP candidate is derived before the two history scans.
