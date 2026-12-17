# RE-011 · #3917 · Vote tracker map removal

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
[Batch 20](../RE-011-node115-bridge-identity-batch-20/) left open the two map
removals 0x3ce4f30 and 0x3ce8580 that it calls. What do they do, and which
functions do they reach?

## Result

[SmallMap::remove](../../../src/bridge/src/small_map.rs) compiles to both
removals. The map keeps sorted rows in a deque, or a tree once it is large.
After a removal a tree with fewer than 32 rows becomes a deque again, even if
the key was missing. A missing flat key returns early.

[Wave 6](../RE-011-i3917-bridge-fde-wave6/) registered these two ranges first,
from its own harness. This packet does not register them again. It follows
their calls and adds the 15 functions below them that had no window:

| VA | Role | Bytes | Outside RELA fields | Raw equal |
| --- | --- | ---: | ---: | ---: |
| 0x4557cc0 | find a vote row by key | 739 | 719/719 | 719 |
| 0x37127f0, 0x3712690 | remove a row from the tree | 350 each | 310/310 | 310 |
| 0x35ad220, 0x35adf40 | remove a row from a leaf, rebalance | 3353 each | 3229/3229 | 3229 |
| 0x3dbbcd0, 0x3db4bb0 | collect the tree rows | 653 each | 601/601 | 603, 602 |
| 0x393b810 | release remaining signature rows | 339 | 303/303 | 306 |
| 0x393ed40 | release remaining vote rows | 342 | 306/306 | 307 |
| 0x38f61e0, 0x38f5cc0 | unwind guards of those two | 320, 323 | 292/292, 295/295 | 296, 299 |
| 0x36d85a0, 0x36d6610 | release one row | 204 each | 184/184 | 186 |
| 0x34a76d0, 0x34a6ad0 | release one row, second copy | 204 each | 184/184 | 185 |

In each pair the signature tracker comes first. That is 11,591 bytes. All 15
are standard library code or drop glue for the bridge key and entry types.

[Four tests](../../../src/bridge/tests/small_map.rs) cover row order, missing
keys in both forms and the limit at 32 rows.

## Verification and limits

- [verify.py](verify.py) starts at the two removals and follows every compiled
  call. Each compiled symbol must stand for one target function. It also
  checks GOT slots, imports, panic texts and source locations. 165 omitted
  masks and 438 changed bytes are rejected.
- Destinations were read from the target, not predicted, so the windows are
  relocation qualified. 660 relocation bytes stay masked.
- This build uses the default ThinLTO import limit. 73 and 160 also match,
  72 does not. Batch 20 needed 71, so one setting does not explain both.
- The [probe](probe.rs) keeps the release of a tree map as a call, in its own
  module. The calls to 0x393cba0, 0x393b100, 0x393b810 and 0x393ed40 from
  that code are checked by address only, as are six other callees listed in
  `records.json`.
- Names are inferred. The rest of the bridge denominator is outside this
  result. No gate changes.

## Offline replay

Rust 1.95.0. Nothing here is executed.

```sh
p=research/work-items/RE-011-node115-bridge-identity-batch-21
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
```
