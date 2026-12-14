# RE-002 · IndexMap 32-byte bucket growth

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Two more [Wave 13](../RE-002-node115-wave13-monomorph-census/) FDEs
match unmasked, improving from 1,135 to 1,283 bytes after 37 placements.
The 913-byte `insert_full` at 0x26f07b0 was deferred in the
[ordered insertion comparison](../RE-002-node115-indexmap-insert-pairs-link/).
The 370-byte `reserve` at 0x26f61e0 shares its map. Both retain the original IDs.

## Observations and hypotheses

* Recompute the three runs with all 17 insertions and the reserve FDE
  excluded. The insertion's rank among 24 landmarks predicts a rehash
  slot at 0x64e6300. This is also the sole missing pair among the third
  run's 32 observed pairs. The old search selected 1,953-byte and
  1,969-byte rehash candidates. Here the slot points to a distinct
  1,954-byte FDE at 0x4efc810.
* FDE 0x2a8ccc0 calls the reservation, then inserts on the same r15
  receiver and advances by 20 input bytes. The new compiler sections
  agree on one rehash symbol. This selects the reservation from several
  byte-identical bodies with different relocation targets.
* Decode the two remaining calls through the predicted slot. The outer
  caller at 0x4e2a580 also loops by 20 bytes and calls 0x4eef620. That
  inner function passes 32 twice to reserve operations and uses the
  adjacent growth slot at 0x64e62f8. Its callee matches the compiled
  `grow_one` shape. The three nearest other FDEs with two `finish_grow`
  calls each agree on the allocator destination.
* The [byte comparison](linked-comparison.json) records all 308 negative
  assignments. The [field report](partial-comparison.json) has no unresolved
  placements. Shifts by eight fail for all 37 fields. Flipping one bit
  independently at each of 1,283 offsets fails every comparison.

Helper discovery masks only compiler fields. Final scoring includes every
byte of both callers. The compiler rehash body has 1,953 bytes, so its own
reconstruction and original source identity remain open. No helper or
adjacent interval is counted here. Five 924-byte duplicate insertions
from the earlier comparison still need independent assignments.

## Offline replay

Use the [IndexMap version procedure](../RE-002-node115-indexmap-version-link/README.md#replay)
through the locked build with Rust 1.95.0, Python 3.14, pyelftools 0.33
and Capstone 5.0.7. Keep its shell variables. Run once per fresh root.
Select the library builds containing the 2.10.0 source marker to avoid
any stale 2.7.1 objects. Neither executable is run.

```sh
set -e
packet=research/work-items/RE-002-node115-indexmap-small-reserve-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
git show e71dd376b1d38126b8a03d2f9667946e2cb9970a:research/byte-windows.json > "$tmp/map-registry.json"
deps="$tmp/build/$target/release/deps"
python3 -B "$packet/rebuild.py" "$tmp/map-registry.json" "$vd" "$tmp/harness" "$archives" "$deps"
```

The [offline log](offline.log) covers both reruns.
