# RE-009 #3923 · Populated tree maps in five compact Exchange captures

The ABCI root reader in `hl-node` can now use tree-backed maps in slots
9, 18, 22, 36 and 58. Before the change, the
all-tree fixture left exactly those five slots missing. All 68 focused Rust
tests passed after the change. The same logical entries in wrapping rings
or in trees give identical ordered input streams and the same complete
synthetic root.
The 54 other positions come from the [sealed compact fixture](../RE-009-node115-complete-compact-roots/README.md).

The sole target is Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The Rust source base is `ed7c5833411ba9da7436e5bfc359aa2d2780c215`.
The offline test used the three-line lock correction subsequently committed as
`412ccaedb906cc3243c229ddebd0e340b5e2d46f`. Both revisions have the same
six reader inputs. No registry or acceptance gate changes.

## Findings

The capture at 0x4e34ce0 and descriptor jobs at 0x54423c0 supply 59 positions.
[Replay](replay.py) binds each source address, size, constructor and visitor
from the authenticated ELF. In each of the eleven map readers, the direct
call at reader +0x235 reaches the iterator listed below. Slot 36 uses a direct
jump at 0x430a330 into its map reader. All addresses are ELF virtual addresses.
Each key and value column is given as byte offset / stride. The count is a
16-bit field immediately following the parent edge index.

| Slot and field | Reader | Iterator | Parent | Keys | Values | Count | Edges |
|---|---|---|---|---|---|---|---|
| 9 staking history | 0x3c53ec0 | 0x37c6220 | 0x210 | 0x218 / 8 | 0 / 48 | 0x272 | 0x278 |
| 9 validator records | 0x3c57710 | 0x37c5530 | 0x160 | 0 / 32 | 0x168 / 72 | 0x482 | 0x488 |
| 9 address balances | 0x3c53380 | 0x37c4430 | 0 | 0x60 / 20 | 8 / 8 | 0x13e | 0x140 |
| 18 both owner maps | 0x4da26e0, 0x4da17e0 | 0x51356d0 | 0x160 | 0x168 / 20 | 0 / 32 | 0x246 | 0x248 |
| 18 first inner map | 0x4da2aa0 | 0x5137810 | 0 | 8 / 8 | 0x60 / 104 | 0x4da | 0x4e0 |
| 18 second inner map | 0x4d9f260 | 0x5139a50 | 0 | 8 / 8 | 0x60 / 88 | 0x42a | 0x430 |
| 22 hyperliquidity ranges | 0x3c6c140 | 0x37c9030 | 0x160 | 0x168 / 8 | 0 / 32 | 0x1c2 | 0x1c8 |
| 36 reserve accumulators | 0x3c69bc0 | 0x37c5760 | 0 | 8 / 8 | 0x60 / 72 | 0x37a | 0x380 |
| 58 first outer msc map | 0x3c601f0 | 0x37c2ef0 | 0xb0 | 0xb8 / 20 | 0 / 16 | 0x196 | 0x198 |
| 58 second outer msc map | 0x3c52c00 | 0x37cc0c0 | 0 | 8 / 20 | 0xe4 / 36 | 0x272 | 0x278 |

For example, at 0x37c63f1 the key address in the first row is
`node + 0x218 + 8*i`. The next three instructions starting at 0x37c63fb
select `node + 48*i` for the value. In the last row, 0x37cc28d and
0x37cc291 select `node + 0xe4 + 36*i`. The two layouts have the same
count and edge offsets. Choosing a tree by those offsets alone would read
the wrong columns. The field labels describe the recovered readers.
The same visitor shape cannot identify a unique original Rust type.

The [Rust column reader](../../../src/hl-node/src/checkpoint_root/signature_trackers/columns.rs)
now selects these layouts. A header whose first word is 2^63 supplies root ID,
height and count. The existing checked walker follows only explicitly supplied
allocation images. Ring rows still use the original strides and padding.
Both branches feed separate key and value slices to the same field projections.
The staking history and current records retain independent streams. The
two TWAP owner maps have different inner values. Optional clocks, no-write
quantity leaves, the range guard and sparse owner payloads retain their paths.

## Comparison

The [interpreter harness](../RE-009-i11359-compact-book-records/verify.py)
runs the constructors, visitors and iterators in `tools/x86_115.py`. It
supplies allocation, copy, free, vector-growth, leaf-construction, append and
placeholder-drop hooks. Each run starts with a fresh destination. The
[trace](native.log) records executed steps, source buffers and the iterator
entries observed for the selected map arms. The two JSON records each pin
146 FDE extents and hashes for the observed calls, entry points and direct
jump. No compiled code comparison or relocation mask is claimed.

| Slot, compact offset | Small layouts | Small leaf streams | Large layouts | Large leaf streams |
|---|---:|---:|---:|---:|
| 9, +0x3f08 | 32 | 22 | 2 | 23 |
| 18, +0x3ce8 | 16 | 45 | 2 | 45 |
| 22, +0x3fc8 | 2 | 12 | 2 | 12 |
| 36, +0x4038 | 2 | 12 | 2 | 12 |
| 58, +0x3908 | 4 | 28 | 2 | 29 |

* [Small cases](oracle.json) independently vary all 13 map choices within
  their respective slots. A one bit in the trace selects tree storage.
  Low to high bits follow the reader table, with the validator and balance
  paths repeated for the current record in slot 9. Slot 18 alternates
  owner then inner, first pair then second pair. The fixtures include
  height-zero, height-one and height-two trees. These short trees test order
  without asserting allocator occupancy or a producer's choice of storage.
* [Large cases](large.json) compare all-ring and all-tree endpoints using
  65 entries for each selected nonempty map. Each tree has five separator
  keys and six ten-entry leaves. The two previously empty member sets in
  slots 9 and 58 now have 65 members each. Empty inner maps still supply
  their own counts. A wrapped ring has one unused row filled with 0xcb.
* In each file a case pairs a field buffer index with a list of allocation
  ID and buffer index pairs. The raw hex strings in `buffers` are shared
  between cases. `leaves` records each ordered path and the actual bytes
  presented for hashing. There are 119 paths and 4,607 bytes in the small
  state and 121 paths and 65,200 bytes in the large state.
* The [integration test](../../../src/hl-node/tests/checkpoint_compact_map_branches.rs)
  populates all five fields in the same 0x42c8-byte object at height 41.
  It compares every leaf path and digest, each complete slot digest, and the
  59-position root. When a single slot varies, the other four keep their
  tree-backed inputs. This checks 66 per-slot representations across two
  states. It does not enumerate every cross-slot combination.

The independent [Python reference](../RE-009-node115-hash-signature-tracker-root/reference.py)
encodes the observed paths. Replay first verifies that all 59 sealed slot
encodings reproduce the existing sealed root. Substitution at the five
original positions then gives the following results.

| Synthetic state | Root |
|---|---|
| Small | `e6f5ed0a2d67d17bd47623cb30338cdf829a61f172bca00974dfffbb774ded84` |
| Large | `c940a6381300b69ca8ad4a9434ff3fe4fb953e197b2b33f4bece5b75173866a5` |

The 706 Rust refusal controls cover all 86 and 183 tree-case allocations
removed or shortened by one byte, 69 edits per state to parent links, edge
indices, node counts, duplicate keys, cycles and variant tags, plus 15 bad
root IDs, heights and counts per state. Only the affected slot becomes
unavailable and the complete root is withheld. These checks describe local
admission of synthetic images. No claim is made about a native response to
invalid in-memory objects.

## Reproduction

Run from the repository root on Linux x86-64. The [offline log](offline.log)
contains tool versions, input hashes, the baseline refusal and selected test
output. Both Python fixtures are checked without writing files by default.
No captured binary runs natively. No keys or network inputs are used.

```sh
p=research/work-items/RE-009-node115-abci-compact-map-branches
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-009-node115-complete-compact-roots/replay.py
python3 -B "$p/replay.py" | diff -u "$p/native.log" -
export CARGO_BUILD_JOBS=1 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
export CARGO_INCREMENTAL=0 RUST_TEST_THREADS=1
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml \
  --test checkpoint_compact_map_branches --test checkpoint_root \
  --test checkpoint_compact_roots --test checkpoint_perp_dex_maps \
  --test checkpoint_book_records --test checkpoint_spot_books_orders
```

The evidence concerns populated synthetic compact captures. Persisted file
decoding, sorting and balancing during state updates, arbitrary sizes,
allocation failure, other slot variants and replay to an authenticated
checkpoint root remain open. A next check is whether a restored snapshot
that crosses the ring-to-tree threshold produces these same column layouts.
