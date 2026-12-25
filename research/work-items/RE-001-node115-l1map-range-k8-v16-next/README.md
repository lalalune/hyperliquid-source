# RE-001 · L1Map Range<K, V>::next with 8-byte keys and 16-byte values (0x4e18c50)

Issue #3906 (foundation; the code is the foundation `L1Map` generic). Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and offline compilation only. The node binary is never run.

## Evidence

Change types: non-ui

Proof of change: 0x4e18c50..0x4e18dfe (430 B, one FDE) is the three-state `Range` iterator of the
[RE-006 priority range packet](../RE-006-node115-priority-range/README.md): tag 0 yields nothing,
tag 1 walks a `vec_deque::Iter` over 24-byte `(K, V)` rows (key at +0, value at +8; swaps in the
second slice when the first is empty), any other tag walks a `btree_map::Range` whose leaf keeps
values at +0 (stride 16), keys at +0xb8 (stride 8), `parent_idx` at +0x110, `len` at +0x112 and edges
at +0x118. That is `next` instantiated with an 8-byte key and a 16-byte value.

Its only caller, 0x5acca00 (unregistered, called from 0x5a5e1e4), calls it twice and clones each
value as two `Arc` strong counts (`lock inc` on both words) into a `Vec` of 16-byte elements, so the
real value is probably a pair of `Arc`s (inference, not proven). The key and value types used here
are layout stand-ins (`u64`, `[u64; 2]`): only their sizes and the row layout are established.

`crate/` is the crate of
[RE-008-node115-l1map-range-k20-v56-next](../RE-008-node115-l1map-range-k20-v56-next/README.md)
(itself the RE-006 crate: `node115-base` L1Map model, ThinLTO, overflow checks, tikv-jemallocator
0.6.0, vendored path patches) with `k8range` / `k8range_next` for `L1Map<u64, [u64; 2]>` in
place of the 20/56-byte pair. `verify.py` is that packet verifier with this extent, length and
field offsets.

| Copy | Rebuild | Raw equal | Equal outside fields |
| --- | --- | ---: | ---: |
| 0x4e18c50 | `Range<K, V>::next` 0x3a940 | 414/430 | 414/414 |

The 16 differing bytes are four 4-byte fields, read from the rebuild `.rela.text`:

| Offset | Kind | Rebuild | Node #115 |
| ---: | --- | --- | --- |
| 403 | PC32 | panic Location `navigate.rs` 79:47 | Location `/rustc/59807616e…/library/alloc/src/collections/btree/navigate.rs` 79:47 (0x64a3760) |
| 409 | GOTPCREL | `core::option::unwrap_failed` | GOT 0x64df830, RELATIVE writer 0x1680c10 (anchored by RE-002-node115-sysroot-call-link) |
| 418 | PC32 | Location `navigate.rs` 78:53 | Location 78:53 (0x64a3748) |
| 424 | GOTPCREL | `unwrap_failed` | GOT 0x64df830 |

The Location records are the same two that the RE-008 k20/v56 copy 0x4e18aa0 references. No #115
byte is copied into the rebuilt body.

Test results: two fresh offline builds agree; all 860 single-bit corruptions of either body are
rejected; the unit test also rejects a wrong relocation kind and every wrong destination. `tools/byte_window_overlaps.py` prints no overlap with this window registered on top of
origin/main 9ca63c36f2, so the extent was not registered before (offline.log).

Runtime logs: [Offline verification](offline.log).

```sh
P=research/work-items/RE-001-node115-l1map-range-k8-v16-next
python3 -B "$P/verify.py"
python3 -B -m unittest -v tests/test_l1map_range_k8_v16_next_115.py
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Open: the real key and value types, the caller 0x5acca00 (range values cloned into a Vec) and its
owner, and unwind equivalence (left to the bulk unwind run).
