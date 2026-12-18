# RE-001 #3929 · Three enclosing order book drops

Foundation allocation, rust-core dependency. Static Linux x86-64 node
#115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 28c35d1907. Can the caller of each paired level drop be rebuilt
with one enclosing Rust layout? The three S3 ledger rows have empty
attribution. All addresses are ELF VAs with exclusive ends.

## Observations

| FDE | Direct caller starts | Level pair | Raw equal |
|---|---|---|---:|
| 0x187c3d0..0x187c715 | 0x1b68ce0 (4 sites) | 0x1882af0 | 726/837 |
| 0x18aab80..0x18aaec5 | 0x1adb670 (4 sites) | 0x187e0c0 | 717/837 |
| 0x1db8440..0x1db8785 | 0x1da01a0, 0x1f71600 | 0x1d97200 | 718/837 |

At +14 each body advances by 168 before the call at +21 to the
[paired map drop](../RE-001-node115-paired-level-maps/README.md).
The two table drops use bucket masks at offsets 32 and 88. The
overflow paths reference hashbrown-0.15.2/src/raw/mod.rs at 2489:9
and 169:43 via 0x64459b0 and 0x6445938. The compiled and target
Location path lengths differ (75 vs 69). Only the suffix, line and
column agree. For 0x1db8440 the 160-byte bucket loop calls 0x22fa200
at 0x1db8540 and 0x1db8730. That destructor also appears as
UserCloidTracker in the
[trading decoder comparison](../RE-010-alt-trading-state-json-decoders/README.md).
The vector at +128 has stride 272, skips tag 2, and otherwise frees
8-byte and optional 32-byte elements. The last map at +232 frees
112-byte entries or tail calls a tree drop.

## Inference and independent build

The fields agree with a book containing two sides, an order ID index,
a per-user tracker, an order slab and user state. The names are
inferred from the call graph and the layout in the trading harness.
probe.rs uses layout representatives. UnsafeCell suppresses competing
niches so the vacant slot uses the two-state flag's third value.
The hash builders, key identities, padding, total object size and
in-memory use of UnsafeCell are unproven. Moving 16 bytes from the
second IndexMap's hasher into a prefix inside the slab kept the
vector offset but produced 834 bytes. Its unwind cleanup received
+112 instead of +128 and the shorter displacement fails the extent.

Each target matches the same complete core::ptr::drop_in_place symbol
outside 31 compiler relocations (PLT32, GOTPCREL or PC32, four bytes,
addend -4). census.json records every field and destination, call
site, FDE, CFI and LSDA. Raw object bytes are in bodies.bin once.
The three disjoint windows have 2,161/2,511 raw bytes equal and
2,139/2,139 equal outside 93 fields. All are relocation-qualified.
No complete body is raw equal. The full 88-byte exception tables and
CFI programs excluding trailing zero padding agree.

The separate peer_check compares the three target graphs. It follows
each differing direct edge until destinations coincide. All 20 pairs
agree outside decoded external call/jump rel32 and RIP displacements,
with identical field positions. For example the first tree target
0x247dc00 and 0x2471170 lead to distinct but matching 112-byte,
388-byte and 95-byte descendants. This target-only check grants no
source credit and supplies no masks to the compiler comparison.
Indirect edges, transitive compiled identity, runtime helpers,
unwind personality, full data and whole-ELF placement remain open.
The outer build has different inlining from the paired build. No
joint build or gate claim. Next trace direct caller 0x1da01a0 to
check the enclosing stride.

## Reproduce

Run at repository root on Linux x86-64, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, rustc 1.95.0. The script builds jemallocator from
the paired packet's locked harness and IndexMap 2.7.1 from the locked
fam-a-type-drop-glue harness offline. The index build remaps the
repository prefix to a dot. Both probe builds use ThinLTO, 16 units,
overflow checks and a disabled link. No captured code or probe runs.

```sh
p=research/work-items/RE-001-node115-book-outer-drops
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
```

Use `--generate` for initial output and `--register` followed by
`make catalogue` for the dep-rust-core-02 shard. offline.log records
the repeat comparison, changed opcode, one-byte truncation and 93
redirect controls. Each redirect still passes masked comparison and
fails the independent destination check.
