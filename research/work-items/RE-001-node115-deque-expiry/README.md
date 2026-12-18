# RE-001 #3929 · Deque membership and expiry filters

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c351d6643e. Consensus allocation, rust-alloc dependency.
Can one build reproduce the two unassigned S3 ledger entries 21856
and 21862, including key comparison, compaction and unwinding? All coordinates are ELF
virtual addresses with exclusive ends.

## Observations

At 0x24c1880..0x24c1e8c the only direct caller is 0x2e210f0 at
0x2e2129f. After the call it checks the representation tag and compares
length against 32. The callee checks the root pointer at 0x24c18b2.
An empty tree rejects every row. In a nonempty tree the node length
is at +362 and child pointers start at +368. memcmp at 0x24c1981
compares 32 bytes at a time. Equality at 0x24c19a4 advances without
removing the row. A leaf miss enters compaction at 0x24c19ed. The
second traversal uses memcmp again at 0x24c1ab1. The cleanup at
0x24c1d31 steps by 104 and passes the field at +32 to 0x24b45f0.
The panic literal and Location are shared with the expiry FDE below.

The FDE at 0x24c3c50..0x24c418f has one direct call from 0x2e157c0
at 0x2e18be4 in the full .text E8/E9 scan. The caller references
node/src/consensus/mempool.rs at 516:38 and 517:47 through 0x6451bb8
and 0x6451bd0. The callee reads the ring length at +24 and branches
on zero before examining a row. Its panic path references the 32-byte
assertion at 0x457ee0 and alloc/src/collections/vec_deque/mod.rs
971:9 at 0x64315c0. The source bytes, dynamic pointers and coordinates
agree. census.json contains the call site, data edges and unwind bytes.

The first traversal uses a pointer to row+32. At 0x24c3cce it checks
the word at row+56 for 0x8000000000000001. Equality selects row+112,
otherwise row+192. The increment at 0x24c3cf0 leaves the comparison
operand at u64::MAX on wrap. The unsigned branch at 0x24c3cfb takes
the rejection path strictly below the cutoff. At 0x24c3d61..0x24c3d76
it copies the leading 32 bytes of the rejected entry to the output
vector. The second traversal repeats the predicate and swaps retained
rows into gaps. The tail cleanup handles both contiguous and wrapped
ranges. Calls at 0x24c3fde, 0x24c4052 and 0x24c409d release the nested
value at +56.

## Inference and comparison

set.rs keeps rows by BTreeSet membership. The node layout is consistent
with eleven 32-byte keys and zero-sized values. The 72-byte Group model
comes from RE-001-node115-foundation-map-owned/owned.rs (MIT). The
retained second instantiation with 48-byte keys forces a shared drop
of Group. Its 1580-byte retain body gets no attribution or credit.
Omitting that instantiation gives 1516 bytes instead of 1548 and calls
tuple cleanup. The upstream Arc release in keys.rs reproduces the
indirect slow path via 0x64e4cb8 to 0x5a8e7c0. The 360-byte vector
element contains an opaque field at +16. The probe's recursive Payload
only models an out-of-line destructor there. Its 194 bytes cannot
represent the 4242-byte dispatch at 0x2309b80..0x230ac12.
The actual payload and the caller's source-level name remain unknown.

probe.rs models a key and mutable payload passed separately to a
predicate in VecDeque::retain_mut. It uses the layouts from
RE-001-node115-map-choice-drops with opaque trailing storage. Cell is
a probe choice to reproduce reads of the cutoff across calls. No claim
about the original type, units of time, source-level API, crate split
or recovered application names. The inferred rule keeps equality and
the maximum value, including at a cutoff of u64::MAX.

| Function | Bytes equal raw | Equal outside fields | Fields |
|---|---:|---:|---:|
| 0x24c1880 retain_mut | 1480/1548 | 1480/1480 | 17 |
| 0x24b45f0 group drop | 176/210 | 174/174 | 9 |
| 0x24aebc0 truncate guard | 104/116 | 100/100 | 4 |
| 0x24b5b90 batch drop | 170/194 | 170/170 | 6 |
| 0x24c3c50 retain_mut | 1257/1343 | 1255/1255 | 22 |
| 0x24b4070 nested drop | 613/659 | 611/611 | 12 |
| 0x24abea0 tuple drop | 39/45 | 37/37 | 2 |
| 0x24ac6f0 slice drop | 133/151 | 131/131 | 5 |

Only the two retain_mut rows are registered. Each has one masked match
across same-size FDEs and zero wholly raw matches. The two roots have
2737/2891 equal raw bytes and 2735/2735 equal outside the 39 fields.
bodies.bin concatenates their complete compiler sections in VA order.
Each comparison uses only the object's four-byte
PC32, PLT32 or GOTPCREL fields with addend -4. Every root destination
is checked separately. The root CFI agrees after removal of trailing
zero padding and the two full exception tables (68 and 80 bytes) agree. The verifier
checks the CFI and exception tables of five cleanup helpers as well.

keys.rs makes the shared Vec push specialization available from
an upstream rlib. Without it the two growth calls use PLT32 and
the root shrinks to 1327 bytes. Both target calls use GOT slot
0x64e5108. The verifier checks its destination against the previously
linked 100-byte grow_one at 0x5962b60 in RE-002-node115-vecdeque-growth-link,
including alignment 1, size 32 and finish_grow at 0x5963650. This
standalone probe produced a different 38-byte grow_one in exploration.
The linked growth evidence is separate. No joint build claimed.
Six cleanup bodies are compared in the same build.
Deeper tree helper calls are checked by destination and symbol only.
See RE-001-node115-map-choice-drops for their configuration dependence.
Runtime callee bodies, indirect callers, tuple CFI, exception personality,
final placement and overall identity remain open. No gate change.
Next test the time predicate of the 120-byte row filter at 0x24c3050.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3,
pyelftools 0.33, Capstone 5.0.7 and rustc 1.95.0. Static only.
The verifier builds the locked jemallocator offline, then compiles
the Rust sources twice at opt-level 3, overflow checks on, 16 codegen
units and ThinLTO with linking suppressed. No target or probe execution.

```sh
p=research/work-items/RE-001-node115-deque-expiry
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
```

Use --generate to regenerate evidence and --register followed by
make catalogue for dep-rust-alloc-02. offline.log includes the single-key and local
growth controls and the opcode, length and redirected operand controls.
