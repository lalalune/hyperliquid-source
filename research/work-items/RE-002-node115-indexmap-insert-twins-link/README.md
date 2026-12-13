# RE-002 · IndexMap cleanup twins

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Five complete insertion FDEs match 5,348 bytes with no masks, up from 4,812 raw source bytes. All 135 placed relocations agree. Shifting every address by eight changes 136 bytes. All 256 alternate field placements for the five fail.

## Distinguishing identical helpers

The [earlier trial](../RE-002-node115-indexmap-insert-cleanup-link/) left two 192-byte bucket callers open because the two cleanup functions have the same implementation. This separate test rebuilds those two and four 56-byte bucket callers using indexmap 2.10.0. No previous comparison, relocation or trial result enters the calculation. All 42 census insertion and removal bodies are excluded from outside scans.

The [reserve groups](../RE-002-node115-indexmap-insert-link/) independently bracket every caller. Only one group uses increasing slot pairs through all 22 outside insertions. Its open intervals intersect the compiled rehash choices at exactly one slot each. Each selected pair also occurs once in the third run. Those outside calls distinguish the stack argument from a loaded pointer for each payload.

Six common rehash slots have repeated final cleanup calls in all three groups. Ordering these by their cleanup targets gives exactly one longest common subsequence of four slots, in order `0x64e63e0`, `0x64e6320`, `0x64e6340`, `0x64e6310`. Another disjoint call with two identical transfers identifies a unique fifth cleanup landmark in each group. Neighboring functions with matching sizes within 64 KiB of both ends of the chain are compared using every byte outside RIP displacements and the ordered resolved targets for every such displacement. This intermediate test is solely for identity of unmeasured helpers.

Both 120-byte signatures and the 117-byte signature have repeated occurrences. The replay enumerates every injection of the three reference pairs into matching local FDEs. Exactly one of 24 assignments in each group preserves the full order among all six destinations and the landmarks. In particular the separate 192-byte stack and pointer destinations fall on opposite sides of all four common calls. The proof depends on this local ordering and the disjoint role evidence. Generic payload type names, synthetic drop bodies and whole dependencies remain unverified.

For the second group, three independent outside callers of each 1076-byte insertion share nested buffer cleanup helpers. The enclosing bucket width is 56 in both cases. Their 64- and 56-byte loop strides distinguish the two payloads independently of either insertion's relocations.

| Caller | Grow slot | Predicted rehash slot | Stack cleanup | Pointer cleanup | Result |
| --- | --- | --- | --- | --- | --- |
| 0x26eefc0 | 0x64e6298 | 0x64e62a0 | 0x26ac5e0 | 0x26b7310 | exact |
| 0x26effd0 | 0x64e62d8 | 0x64e62e0 | 0x26a99d0 | 0x26b4170 | exact |
| 0x26f37a0 | 0x64e63a8 | 0x64e63b0 | 0x26a9dd0 | 0x26b4b50 | exact |
| 0x3ecbc10 | 0x64e62d8 | 0x64e62e0 | 0x3ddc830 | 0x3ddd8f0 | exact |
| 0x3ecd560 | 0x64e63a8 | 0x64e63b0 | 0x3ddc8b0 | 0x3ddd970 | partial |
| 0x3ece410 | 0x64e6298 | 0x64e62a0 | 0x3ddce60 | 0x3dddd80 | exact |

## Rejected field

At `0x3ecd560 + 874` the paired rehash slot produces `e28a6102`, which fails. One alternate slot, `0x64e62e0`, points to the same rehash function yet reproduces the field. That address is an observation only. The partial archive retains the four original source bytes at the rejected relocation. Its 1,072 of 1,076 equal bytes, 24 accepted fields and 69 failed alternate placements earn no additional exact FDE.

## Replay

Follow the [indexmap version replay](../RE-002-node115-indexmap-version-link/README.md#replay) through the offline Cargo build in two fresh roots. Run the following in each root. No captured code executes.

```sh
packet=research/work-items/RE-002-node115-indexmap-insert-twins-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$vd" "$tmp/harness" "$archives" "$tmp/build/$target/release/deps"
```
