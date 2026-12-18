## RE-008 #3926: drop glue of a struct holding an IndexMap, 12 copies of shape 659ffef6ae (node 115)

Clean-room, MIT. No Hyperliquid binary is executed; the harness is project-authored Rust built
with rustc 1.95.0 (ThinLTO, opt-level 3, overflow checks) against the repository's vendored
indexmap 2.7.1, hashbrown 0.15.2 and tikv-jemallocator 0.6.0.

### Result

12 node 115 .eh_frame FDEs of 228 B each (**2,736 B**) are relocation-qualified matches of one
harness body (offline.log: PASS 12 windows, 2,352 non-relocation bytes equal, every relocation
destination decoded). These are new windows; none of the extents was registered before.

### What the bytes show (observation)

* 0x88: an optional Vec (niche 2^63 in the capacity word) of 80-byte rows with no drop, freed first;
* 0x58: a hashbrown 0.15.2 RawTable of usize (ctrl at 0x58, bucket mask at 0x60), freed through the
  allocator-api2 path (zero-size test, alignment flag for sizes below 16) with overflow-checked
  layout arithmetic (panic locations in z_vendor/hashbrown-0.15.2/src/raw/mod.rs);
* 0x40: the IndexMap entries Vec of 64-byte buckets with no drop; the landing pad frees it
  when the table free unwinds.

### Identity (inference, and its limits)

The real type name is **not** identified. The harness type Outer { rows, inner: Inner { plain,
map } } is a layout-equivalent representative: any type with this layout and drop order compiles
to the same bytes. Callers include the rmp-serde exchange-state decoder 0x1850600 and ABCI state
load paths, so the type is L1 state data. Following the existing convention for unidentified
struct drop glue, the windows are registered as foundation / rust-core, not as consensus
first-party credit.

### Controls (negative results, in offline.log)

* optional Vec declared after the map (dropped last): 0/12 match.
* 72-byte rows instead of 80: 0/12 match.
* 48-byte map buckets: 0/12 match.

### Reproduce

    python3 -B research/work-items/RE-008-node115-indexmap-struct-drop/verify.py
    python3 -B research/work-items/RE-008-node115-indexmap-struct-drop/verify.py --build
    python3 -B research/work-items/RE-008-node115-indexmap-struct-drop/verify.py --controls

The build passes a remap-path-prefix flag (from targets.json) so panic locations carry the
/home/ubuntu/hl/code_Mainnet/z_vendor prefix seen in node 115. The build is offline and locked;
allocator-api2 0.2.21 comes from the local cargo registry cache.
