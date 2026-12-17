# RE-006: exact compiled-byte matches for the node #115 BTreeMap search_tree family

- Component ID: `orderbook` (RE-006); generic `alloc` container instances shared with RE-007/RE-010 callers
- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Toolchain: `rustc 1.95.0 (59807616e 2026-04-14)`, `--edition=2021 -C opt-level=3 -C overflow-checks=yes -C lto=thin -C save-temps`
- Claim status: observation (byte equality, FDE extents, node offsets); inference (value-type witnesses)
- Scope: the 11 cursor/key search bodies already mapped by the RE-006 cursor packets
  (`RE-006-node115-variant-cursor`, `-sibling-search`, `-u32-twin-search`, `-runnerup-search`,
  `-remaining-members`). Excluded: their callers, insert/remove/split bodies and any other
  BTreeMap instance not listed below.

## Reproduce

```bash
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-006-node115-btree-search-byte-matches/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_btree_search_byte_matches_115 -v
(cd research/work-items/RE-006-node115-btree-search-byte-matches && sha256sum -c MANIFEST.sha256)
```

`verify.py` authenticates the binary, reads each window extent from the target FDE
(`.eh_frame_hdr` binary search, then `pc_begin`/`pc_range`), compiles `main.rs` once, collects
every outlined `alloc::collections::btree::search::NodeRef::search_tree` instance, and requires
each target window to equal **exactly one** compiled body byte for byte. `--self-test` adds a
corruption control (one flipped target byte must fail). `--write` regenerates `records.json`;
without it the verifier fails on any drift. Two consecutive builds produce identical records.

## Evidence (observed)

All 11 bodies have FDE `pc_range` 146 B and are the std `search_tree` loop: linear
`Ord::cmp` scan of up to `len` keys, then `Found(node, height, idx)` (tag 0), or a descent
through `edges[idx]` while `height != 0`, else `GoDown` (tag 1). Integer keys compare with
`seta/sbb` (unsigned) or `setl/setg` (signed `i32`).

| Target | Key | Node key base | Node `len` word | Value witness (size, align) | Prior map |
| --- | --- | ---: | ---: | --- | --- |
| `0x35bf3c0` | u64 | `0x008` | `0x13e` | `[u32; 5]` (20, 4) | remaining-members |
| `0x35bd800` | u64 | `0x168` | `0x1c2` | `[u64; 4]` (32, 8) | variant B |
| `0x35bddb0` | u64 | `0x218` | `0x272` | `[u64; 6]` (48, 8) | remaining-members |
| `0x35be560` | u64 | `0x2c8` | `0x322` | `[u64; 8]` (64, 8) | runner-up |
| `0x1d65b20` | u64 | `0x008` | `0x37a` | `[u32; 18]` (72, 4) | remaining-members |
| `0x4d380a0` | u64 | `0x008` | `0x37a` | `[u32; 18]` (72, 4) | twin of `0x1d65b20` |
| `0x35bd660` | u64 | `0x008` | `0x0ba` | `[u32; 2]` (8, 4) | variant A |
| `0x35bd8a0` | u64 | `0x008` | `0x0e6` | `[u32; 3]` (12, 4) | remaining-members |
| `0x35be3b0` | i32 | `0x0b8` | `0x0e6` | `[u64; 2]` (16, 8) | remaining-members |
| `0x35bf460` | u64 | `0x798` | `0x7f2` | `[u64; 22]` (176, 8) | sibling |
| `0x35bf500` | u32 | `0x2c8` | `0x2f6` | `[u64; 8]` (64, 8) | u32 twin |

Layout follows rustc field reordering of `LeafNode` (parent, parent_idx, len, keys[11],
vals[11]): values sort ahead of the keys when their alignment is 8, after the keys when it is 4.
The verifier checks the `len` displacement in the prologue and the key-compare displacement in
the target bytes, so the node offsets are observed, not assumed.

## Implementation and comparison

`main.rs` (MIT, no dependencies) instantiates one `BTreeMap` per layout and uses it through
`get`, `contains_key`, `remove` and `insert`. In the probe the callers inline the search, and
the outlined `search_tree` bodies are not reached through caller relocations, so instances are
matched structurally: each target must equal exactly one distinct compiled body. Result:
**11/11 windows, 1,606 B, raw-equal, 0 masked bytes, 0 relocations**, 10 distinct layouts
(`0x1d65b20` and `0x4d380a0` are byte-identical copies of one instance in two codegen units).

## Results and limitations

- Measured: 11 FDE windows / 1,606 B exact. These are generic std container instances; the
  callers belong to orderbook, exchange (RE-010) and staking/borrow-lend (RE-007) packets, so the
  windows must be counted once project-wide, not once per caller component.
- Inferred, not observed: the value types. Only value size and alignment reach these bodies; the
  table gives a witness of matching size/alignment, not the original type.
- Not covered: the caller-side inlined searches, BTreeMap insert/split/remove helpers for the
  same layouts, and the orderbook component denominator (`total_function_windows` remains
  unmeasured).
- No `research/progress.json` gate or counter change is requested.

Next question: do the same layouts have outlined insert/split/remove helper bodies in node
#115 that compile byte-identically from this probe, closing the container helpers that the
orderbook level map depends on?

## Registry overlap (correction, 2026-12-17)

An independent audit found that this packet headline overstated what it adds. Checked by
`research/work-items/RE-006-node115-btree-registry-overlap/overlap.py` (output in that packet
`overlap.json` and `offline.log`): **10 of the 11 windows (1,460 B) were already registered** in
`research/byte-windows.json` as foundation `rust-alloc` windows with the same extents and a source
body hash equal to the target body hash: `node115-w3-thinlto-rust-alloc-35bf3c0`, `-35bd800`,
`-35bddb0`, `-35be560`, `-35bf500`; `node115-w5-thinlto-rust-alloc-1d65b20`, `-4d380a0`;
`node115-w2-thinlto-35bd660`; `node115-rust-vendor-w8-rust-alloc-35bd8a0`;
`node115-w20-sysroot-mono-35bf460`. This packet is independent corroboration for those 10.
The net-new result is **1 window, 146 B**: `0x35be3b0..0x35be442` (`i32` key). These are generic
std monomorphizations owned by foundation (`rust-alloc`), not first-party orderbook bytes.
