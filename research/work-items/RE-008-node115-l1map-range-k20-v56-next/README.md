# RE-008 · L1Map Range<K, V>::next with 20-byte keys and 56-byte values (2 copies)

Issue #3926 (consensus part list; the code is the foundation `L1Map` generic). Linux x86-64
node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and offline compilation only. The node binary is never run.

## Evidence

Change types: non-ui

Proof of change: 0x4e18aa0..0x4e18c50 and 0x262dae0..0x262dc90 (432 B each) have the same
code. Each is a three-state iterator: tag 0 yields nothing, tag 1 walks a `vec_deque::Iter`
over 80-byte `(K, V)` rows (key at +0, value at +0x18), any other tag walks a
`btree_map::Range` whose leaf keeps values at +8 (stride 0x38), keys at +0x270 (stride 20),
`len` at +0x34e and edges at +0x350. That is the `Range` enum and `next` of the
[RE-006 priority range packet](../RE-006-node115-priority-range/README.md), instantiated with
a 20-byte key and a 56-byte value. The first copy is called from the exchange function at
0x54a9c70, the second from 0x2bdf8f0.

`crate/` is the RE-006 crate (MIT, `node115-base` L1Map model, ThinLTO, overflow checks,
tikv-jemallocator 0.6.0) with vendored path patches so it builds offline, plus
`krange`/`krange_next` for `L1Map<[u8; 20], [u64; 7]>`. The key and value types are
layout stand-ins: only their sizes and the row layout are established.

| Copy | Rebuild | Raw equal | Equal outside fields |
| --- | --- | ---: | ---: |
| 0x4e18aa0 | `Range<K, V>::next` 0x3ad70 | 416/432 | 416/416 |
| 0x262dae0 | same body | 416/432 | 416/416 |

The 16 differing bytes are the four 4-byte fields, read from the rebuild `.rela.text`:

| Offset | Kind | Rebuild | Node #115 (both copies) |
| ---: | --- | --- | --- |
| 405 | PC32 | panic Location `navigate.rs` 79:47 | Location `/rustc/59807616e…/library/alloc/src/collections/btree/navigate.rs` 79:47 (0x64a3760, 0x642fc08) |
| 411 | GOTPCREL | `core::option::unwrap_failed` | GOT 0x64df830, RELATIVE writer 0x1680c10 (anchored by RE-002-node115-sysroot-call-link) |
| 420 | PC32 | Location `navigate.rs` 78:53 | Location 78:53 (0x64a3748, 0x642fbf0) |
| 426 | GOTPCREL | `unwrap_failed` | GOT 0x64df830 |

The rebuild resolves the std source path to the local rust-src copy, so its Location
records name a longer path with the same `library/alloc/src/collections/btree/navigate.rs`
suffix and the same line and column; the verifier requires the exact `/rustc/` path on
the #115 side and the suffix on the rebuild side. No #115 byte is copied into the rebuilt body.

Test results: two fresh offline builds agree; for each copy all 864 single-bit corruptions
of either body are rejected; the unit test also rejects a wrong relocation kind and every
wrong destination. Before this packet neither extent was registered (checked on
origin/main with `overlaps.py` and the shard files).

Runtime logs: [Offline verification](offline.log).

```sh
P=research/work-items/RE-008-node115-l1map-range-k20-v56-next
python3 -B "$P/verify.py"
python3 -B -m unittest -v tests/test_l1map_range_k20_v56_next_115.py
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Open: the real key and value types, the `L1Map::range` callers in the exchange functions,
and unwind equivalence (left to the bulk unwind run).
