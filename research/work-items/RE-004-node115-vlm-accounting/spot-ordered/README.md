# RE-004 #3913 fees | Recover ordered balance pairs

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3d1b09d512de82ed81f160006aa35a02b18ad263. Independent MIT Rust
src/node115-fees/src/spot_ordered.rs exported by lib.rs.

## Evidence

Change types: non-ui

Proof of change: Previously the ordered branch required a list supplied
in traversal order. OrderedBalances now produces the pairs from physical
nodes and the root, height and remaining count. Caller connection follows
separately. ELF VA 0x3bf4e15 directly calls 0x37c4880 and 0x3bf4e23
reads the first words of RAX and RDX (spot-base/offline.log). The latter
function is already registered as rust-alloc. No new window or gate.

Runtime logs: offline.log has full VA disassembly from FDE 0x1213bf4
[0x37c4880,0x37c4a94), versions, digests and height, width, ordinal,
actual then expected asset and amount. Replay at repository root

```sh
d=research/work-items/RE-004-node115-vlm-accounting/spot-ordered
python3 "$d/replay.py" >/tmp/order.log && cmp /tmp/order.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml
make verify catalogue-check
```

Test results: 1,989/1,989 pairs in each Cargo profile. Static evaluation
starts with the caller's forward cursor and stops before each ret,
checking the remaining count and both exact output offsets. Synthetic
breadth-first nodes carry unique slot markers (16*node+slot and its
complement) to expose order, independent of key sorting. Interpreting
the returned value offset at stride 8 instead of 24 breaks 1,780 pairs.
Empty, prefix and overstated count tests exercise Rust guard behavior.

The first descent follows +368. Ascents use parent +0 and edge u16
+360 against parent length u16 +362. After selecting an internal entry
the next leaf comes from +376+8*i then repeated first edges. Keys start
at +8, values +96. Only their leading words are valued. Tested heights
0–2, excluding the eight-level unroll, invalid snapshot behavior and
panic calls. Assumes coherent immutable backing. No captured execution,
compiler byte comparison, normalization or relocation claim. Next feed
the cursor through account pricing and compare the combined loop.
