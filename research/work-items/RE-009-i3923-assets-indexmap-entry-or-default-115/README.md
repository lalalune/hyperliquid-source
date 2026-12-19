# RE-009 3923: IndexMap entry(k).or_default() wrapper, 20-byte key (0x4e37170, 0x2a8cbc0)

Node 115 only, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Component: assets (see Owner).

## Result

Two complete .eh_frame FDEs of 164 bytes, 0x2a8cbc0 and 0x4e37170, are reproduced by one function compiled from source
in probe/ with Rust 1.95.0, indexmap 2.7.1 and hashbrown 0.15.2 (vendored, offline, ThinLTO, jemalloc):
od_a::<FB<20>, VTD<25>, std RandomState>, the census wrapper m.entry(k).or_default(). 153 and 155 bytes are raw-equal;
the other bytes are the three PLT32 call operands, and replay.py checks that each lands on a .eh_frame FDE:

| Node | IndexMap::hash | RawTable::find | Entry::or_default |
| --- | --- | --- | --- |
| 0x4e37170 | 0x4ef4560 | 0x4eff000 | 0x582c250 |
| 0x2a8cbc0 | 0x2b6e540 | 0x26fe6d0 | 0x26f6bd0 |

0x4ef4560, 0x4eff000, 0x582c250 and 0x2b6e540 are already registered as indexmap/hashbrown windows (hash, find,
or_default). The two node copies are one compiled body with different callees (two codegen units). This packet
closes no gate.

## What the body shows

- hash out of line with the RandomState keys passed as two words (+0x38, +0x40), a 20-byte key copied as 16 + 4 bytes,
  the equivalent closure (&key, entries ptr, len) passed to an out-of-line RawTable::find on the indices at +0x18,
  IndexMapCore::entry inlined (Occupied: indices + bucket, Vacant: key + hash) and Entry::or_default out of line.
- The value type is not visible in this body; it only decides that or_default stays out of line. VTD<25> is a
  build device from the census types, not a claim about the node value type.

## Build devices

The types and exercisers are the census ones (include! of RE-002-node115-indexmap-hashbrown-wave21-census
harness/mix/common/types.rs). With exd (which also calls get_index_of and swap_remove_full, other users of the same
find instance) the 164-byte form appears; with exe it does not (offline.log, negative control).

## Owner

owners.tsv has no owner for either. 0x4e37170 has 8 call sites: 6 in four functions led by assets (0x54e1a00 and 0x54e21b0 twice each,
0x5597a60, 0x559e320) and 2 in functions led by dex-registry (0x538cd30, 0x5397b50).
0x2a8cbc0 has 4 call sites: 3 in functions led by assets (0x2bfb080 twice, 0x2c3edb0) and 1 in the dex-registry
function 0x28cd7a0. The callers of the two copies are themselves same-size pairs (1957/1957, 1498/1498 bytes;
44,573/45,860 for dex-registry). Both windows are registered for assets by caller majority; the owner is a lead, not proved.

## Reproduction

    bash research/work-items/RE-009-i3923-assets-indexmap-entry-or-default-115/build.sh "$TMPDIR"/ie1
    bash research/work-items/RE-009-i3923-assets-indexmap-entry-or-default-115/build.sh "$TMPDIR"/ie2
    python3 -B research/work-items/RE-009-i3923-assets-indexmap-entry-or-default-115/replay.py "$TMPDIR"/ie1 "$TMPDIR"/ie2
    python3 -B research/work-items/RE-009-i3923-assets-indexmap-entry-or-default-115/replay.py
    python3 -B tools/run_tests.py --only tests/test_i3923_assets_indexmap_entry_or_default_115.py

Nothing is executed; the node is read as bytes.
