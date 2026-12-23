# RE-002 node 115: rust-alloc owner corrections 4 (core items tagged rust-alloc)

Lead review for issue 11390. 33 registered node 115 windows (3,933 bytes) carried `dependency: rust-alloc` although
the symbol their own label records is a core item: 32 are `core::ptr::drop_in_place<...>` glue (`_ZN4core3ptr...drop_in_place`)
and one is `<core::iter::adapters::map::Map<I, F> as Iterator>::fold` (0x543e5b0). This packet retags them
`rust-core`. No extent, body, relocation, label or credit count changes; the windows stay registered and compared.

### Rule

A window belongs to the crate that defines the function item its recorded symbol names (RE-002-node115-alloc-owner-corrections-2).
On main before this change, the packet rule (a drop_in_place glue symbol or a trait item whose Self type is in core)
matched 5,118 rust-core windows and 37 rust-alloc windows (scan in [offline.log](offline.log)). 33 of the 37 are retagged
here; the other four are listed below.

### Not changed

- 0x29e7670 and 0x29e8ff0 (drop_in_place::<ArcInner<Vec<T>>>) were in the first draft of this packet, but commit 427bb1641a
  rebuilt them from source as node115-core-drop-partial-29e7670/-29e8ff0 with dependency rust-alloc. That packet owns
  them now; they are not retagged here.
- `node115-paired-map-cleanup-2310210` and `-5956270` are also drop_in_place glue (of a probe stand-in type), but
  RE-001-i3906-paired-map-cleanup/verify.py writes them with `dependency="rust-alloc"`. Retagging them needs that packet
  rerun; left to its owner.
- Drop glue is compiler-generated and mostly runs alloc code (Vec/RawVec deallocation). Tagging it rust-core follows the
  registry convention; it is not a claim about where the inlined bytes come from.

### Windows

| Start | Bytes | Kind | Window |
| --- | ---: | --- | --- |
| `0x152a840` | 123 | core::ptr::drop_in_place glue | `node115-i3929-hse-152a840` |
| `0x152a9f0` | 116 | core::ptr::drop_in_place glue | `node115-i3929-hse-152a9f0` |
| `0x156b1b0` | 121 | core::ptr::drop_in_place glue | `node115-i3929-hse2-156b1b0` |
| `0x15f2880` | 113 | core::ptr::drop_in_place glue | `node115-i3929-hse-15f2880` |
| `0x1696d90` | 21 | core::ptr::drop_in_place glue | `node115-sysroot-storage-shard-1696d90` |
| `0x16cde70` | 113 | core::ptr::drop_in_place glue | `node115-i3929-hse-16cde70` |
| `0x16e6350` | 123 | core::ptr::drop_in_place glue | `node115-i3929-hse-16e6350` |
| `0x16e63d0` | 116 | core::ptr::drop_in_place glue | `node115-i3929-hse-16e63d0` |
| `0x17b01c0` | 116 | core::ptr::drop_in_place glue | `node115-i3929-hse-17b01c0` |
| `0x1c59e30` | 189 | core::ptr::drop_in_place glue | `node115-i3929-hse2-1c59e30` |
| `0x1c5a2f0` | 189 | core::ptr::drop_in_place glue | `node115-i3929-hse2-1c5a2f0` |
| `0x1c5add0` | 189 | core::ptr::drop_in_place glue | `node115-i3929-hse2-1c5add0` |
| `0x1c5b450` | 189 | core::ptr::drop_in_place glue | `node115-i3929-hse2-1c5b450` |
| `0x24ad1e0` | 123 | core::ptr::drop_in_place glue | `node115-i3929-hse-24ad1e0` |
| `0x24ad8b0` | 116 | core::ptr::drop_in_place glue | `node115-i3929-hse-24ad8b0` |
| `0x29e4a60` | 121 | core::ptr::drop_in_place glue | `node115-i3929-hse2-29e4a60` |
| `0x29f1d40` | 121 | core::ptr::drop_in_place glue | `node115-i3929-hse2-29f1d40` |
| `0x2c8dca0` | 227 | core::ptr::drop_in_place glue | `node115-i3929-hse-2c8dca0` |
| `0x2c94750` | 135 | core::ptr::drop_in_place glue | `node115-i3929-hse-2c94750` |
| `0x2e6dfc0` | 115 | core::ptr::drop_in_place glue | `node115-i3929-hse-2e6dfc0` |
| `0x2e6ed90` | 80 | core::ptr::drop_in_place glue | `node115-i3929-hse-2e6ed90` |
| `0x2e87110` | 115 | core::ptr::drop_in_place glue | `node115-i3929-hse-2e87110` |
| `0x2e89740` | 80 | core::ptr::drop_in_place glue | `node115-i3929-hse-2e89740` |
| `0x2f03140` | 121 | core::ptr::drop_in_place glue | `node115-i3929-hse2-2f03140` |
| `0x2f1d910` | 80 | core::ptr::drop_in_place glue | `node115-i3929-hse-2f1d910` |
| `0x34a91d0` | 82 | core::ptr::drop_in_place glue | `node115-i3929-hse2-34a91d0` |
| `0x34aa040` | 82 | core::ptr::drop_in_place glue | `node115-i3929-hse2-34aa040` |
| `0x34aa4b0` | 82 | core::ptr::drop_in_place glue | `node115-i3929-hse2-34aa4b0` |
| `0x44e1160` | 21 | core::ptr::drop_in_place glue | `node115-sysroot-storage-shard-44e1160` |
| `0x4f32a80` | 21 | core::ptr::drop_in_place glue | `node115-sysroot-storage-shard-4f32a80` |
| `0x543e5b0` | 451 | core trait impl item | `node115-sysroot-storage-hub-543e5b0` |
| `0x5a4b8d0` | 21 | core::ptr::drop_in_place glue | `node115-sysroot-storage-shard-5a4b8d0` |
| `0x5bab4a0` | 21 | core::ptr::drop_in_place glue | `node115-openssl-connector-5bab4a0` |

### Reproduce

    python3 research/work-items/RE-002-node115-alloc-owner-corrections-4/correct.py
    python3 tools/run_tests.py --only tests/test_alloc_owner_corrections_4_115.py

`0x2c8dca0` was rebuilt later from tokio 1.53.1 (RE-008-node115-tokio-unbounded-string-chan-drop, commit 6d3c4fb13c). That
packet owns the window with dependency vendored-crates and keeps the row corrected here as `prior_candidate`. The check
accepts such a successor only over the same extent and target body and with a library owner, and still requires the
kept row to be rust-core.

The check fails if any listed window is missing, registered twice, has another extent, no longer names the core item,
or is not rust-core. `--apply` changes only `rust-alloc` to `rust-core` and keeps each registry file formatting.
Tests of the packets that mention these ids pass with the change except two that fail for other reasons (see offline.log).
