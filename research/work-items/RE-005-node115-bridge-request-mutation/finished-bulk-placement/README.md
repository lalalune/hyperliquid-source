# RE-005 #3917 bridge finished withdrawal bulk construction

Component bridge, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at project revision 27b8d7c8bbd3159770b24fa03445f4e454a5f7b2.

## Reproduce

From project root, with rustc 1.95.0, GNU readelf, Python 3 and the
existing locked rsc5_nearfix_t3 dependencies cached, choose fresh paths.

~~~sh
q=research/work-items/RE-005-node115-bridge-request-mutation/finished-bulk-placement
bash "$q/build.sh" work/finished-a work/finished-b
python3 -B "$q/replay.py" work/finished-a work/finished-b
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

The first offline attempt lacked cc 1.13.0. cargo +1.95.0 fetch --locked
with the harness manifest supplied cc and find-msvc-tools from crates.io.
The two builds used work/i3917bulk and work/i3917bulk2. No binary run.
This reuses the unchanged RE-002 sysroot residual census harness, including
its allocator, Rust 2021, release opt-level 3, overflow checks and ThinLTO.
Its lib2 collect_remove uses ([u8;20],u64,()) and (NonZeroU32,u32,u32).
These are representative layouts. The input digest hashes the sorted
JSON file-to-SHA mapping in bodies.json. The lock and manifests are included.

## Evidence

- Change types: non-ui
- Proof of change: finished-tree-promotion traces the call from 0x3ce0cb6
  to 0x388e480. At 0x388e55c that converter calls 0x35997e0. The replay
  verifies the latter edge, both child calls and all three target FDEs
  against compiler FUNC, text section and object FDE extents. ELF VAs
  are mapped through section headers. See the sibling packet for disassembly.
- Runtime logs: offline.log records static checks, compiler and tool versions,
  raw hashes, references and data. bodies.json contains only compiler-derived
  code in raw_hex and placed_hex. No masks or target execution.
- Test results: two independent builds gave the same records. Toggling
  bit zero separately at every byte rejected 2960/2960 corruptions.

| Rust alloc body | VA | Raw equal | Placed equal |
| --- | --- | --- | --- |
| bulk_push | 0x35997e0 | 1420/1491 | 1491/1491 |
| DedupSortedIter::next | 0x3655ac0 | 546/546 | 546/546 |
| bulk_steal_left | 0x3525cb0 | 859/923 | 923/923 |

## Placement and limits

Every signed rel32 uses destination minus four minus field VA. GOTPCREL
uses independently checked target slots. The unwind PLT stub jumps via
the named dynamic import. For the other two PLT32 calls, the relocation
symbols resolve to the very same compiler bodies compared here. PC32 data
uses complete equal compiler constants. Each Location has an absolute
pointer relocation to the same 92-byte NUL-terminated node.rs path
reached via the corresponding target PIE relative relocation. The remaining
fields and original zero pointer bytes match. No dynamic loader, unwind
table, allocator implementation or whole caller equivalence asserted.

Applying just GOT and unwind bindings reproduces the previous 1464/1491
candidate byte for byte. The other seven fields are the two local calls
at +0x1a9 and +0x4ec, two panic messages and three Locations.
The prior negative result is preserved. Initial exploratory single-crate
VecDeque probes did not reproduce the conversion wrapper and are outside
these three comparisons.

## Controller recommendation

Use bodies.json bodies[0].placed_hex offset 0 length 1491 to upgrade
node115-rsc-35997e0 and bodies[1].placed_hex offset 0 length 546 for a
new rust-alloc dependency at 0x3655ac0. Keep the existing exact registration
at 0x3525cb0. No first-party or gate credit requested. Next compare the
ring-to-vector collector at 0x3dcc650 feeding the sort.
