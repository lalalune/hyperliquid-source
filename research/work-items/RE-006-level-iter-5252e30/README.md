# RE-006 #3915 · Which iterator drops the upper book levels?

Orderbook allocation, rust-core dependency. Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs and exclusive ends. Reference base f92be44fba.
The [lower map build](../RE-001-node115-paired-level-maps/) from
6893ad4ec2 left 0x5252e30 outside its scope. This packet reuses its
MIT probe and tests the upper targets independently.

## Observations

Both [level removals](../RE-006-level-remove-4dde9a0/) at 0x4dde9a0
and 0x4dded40 pass the stack address at +0x2dc and call 0x5252e30 at
+0x2df. The same function handles both tree arms of two array drops
(+0xa6, +0x14a) and their single-map exception cleanups (+0x9a).

| Book decoder call | Parent call passing field +0xa8 | Array FDE | Cleanup at +0x18e |
|---|---|---|---|
| 0x49c4280+0xe35 | 0x487eb30+0x15 | 0x4852d60..0x4852f01 | 0x487ee80 |
| 0x4ad3210+0xe35 | 0x48510d0+0x15 | 0x4857540..0x48576e1 | 0x4851420 |

The distinct cleanup destinations at operand +399 separate the two
417-byte bodies. Swapping them fails. The matching source layout is
two adjacent 32-byte maps with 136-byte entries, including a 128-byte
level. The 1,030-byte iterator drop at 0x5252e30..0x5253236 calls
0x51e5b40 at +0x17 and +0x46. Its object symbol picks exactly one of
two 938-byte dying_next implementations. Selecting the other one fails.
Book ownership is inferred from these callers. Original field names and
the distinction between an aliased Drop implementation and drop glue
in the stripped executable remain uncertain.

## Book cleanup

The same Book decoders call their 837-byte parents at +0x21bb, +0x2dcd,
+0x2fd5 and +0x2fff. The new [Rust probe](probe.rs) yields matching
drop glue for 0x487eb30..0x487ee75 and 0x48510d0..0x4851415.
The generated code releases a 24-byte-stride order index at +0, a
160-byte-stride tracker index at +0x38, and a slab at +0x80. Vacant
slots have tag 2. Occupied slots have stride 272 with vector capacities
at +0x50 and +0x78. The second vector is optional. Levels start at
+0xa8. The map at +0xe8 has 112-byte ring entries. The tree arm tail
jumps to 0x524c780 or 0x52472e0 respectively. The ring arm calls
0x585f000 or 0x585f7a0. Each exception path uses the same slab helper
0x4850c30 but a different map cleanup, 0x4858710 or 0x4858780.

These are layout inferences based on destruction and the registered
Book decoder paths. The probe preserves field order for drop and models
only ownership-relevant fields. The empty hasher state, opaque payloads,
state field types and unused scalars do not recover hashing, decoding
or trading behavior. The hashbrown panic records match raw/mod.rs
2489:9 and 169:43 at 0x649e8b8 and 0x649ea60. The verifier remaps the
local vendor prefix to the path observed in #115 before checking these
records. The remapping is a build assumption.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, pyelftools 0.33,
Capstone 5.0.7, rustc 1.95.0 and cached locked dependencies.

```sh
p=research/work-items/RE-006-level-iter-5252e30
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --rebuild >work/upper-level-rebuild.log
cmp "$p/offline.log" work/upper-level-rebuild.log
python3 -B "$p/verify.py" >work/upper-level-replay.log
cmp "$p/offline.log" work/upper-level-replay.log
```

Use --write to regenerate the packet or --register for the orderbook
shard via the existing level-option and cancel-by-ID registrar.
The locked offline tikv-jemallocator build uses four jobs. The probe
runs through rustc with a no-op linker. No node or probe execution.
[windows.json](windows.json) saves the build flags, input hashes, object
symbols, unplaced bytes, relocations and unwind data. [offline.log](offline.log)
records all comparisons and controls. Each probe is compiled twice.

## Results and limitations

The Book probe uses indexmap 2.7.1 and hashbrown 0.15.2 from the locked
RE-001-node115-fam-a-type-drop-glue harness, with tikv-jemallocator 0.6.0
from the upper-struct-drop-glue harness. Its 16-unit build uses LLVM
inline threshold 300. Threshold 225 yields 406 bytes. The successful
build has 715 and 724 raw-equal bytes and matches both parents after
31 relocations each. Both 88-byte LSDAs and both placed FDEs agree.
Together the five rust-core comparisons have 3,209/3,538 raw-equal
bytes and 3,538/3,538 equal after placement. The builds are separate.

The arrays use 16 codegen units and LLVM inline threshold 300. This
build's iterator is 1,257 bytes and fails the extent check. With only
iterator roots, two units and threshold 350, the iterator matches. The
three target bodies have 383, 381 and 1,006 raw-equal bytes respectively,
1,770/1,864 in all. They match completely after placing 26 four-byte
operands. No masks. The two single-map cleanups and dying_next also
match after placement, counted elsewhere. No first-party credit.

Placement uses fixed destinations identified from #115. PLT32, PC32 and
GOTPCREL fields use S-4-P. The verifier checks both navigate.rs
Locations (600:48 and 198:39) through their file relocations, the
sdallocx, panic_in_cleanup and unwrap_failed slots, and the resume import.
The CIE and LSDA bytes match after personality placement. The two array
FDEs and dying_next have four extra trailing zero bytes in the objects.
The verifier checks this exact padding difference separately from the
CFI instructions. All other frames match after placement. Controls
reject changed code and operands, truncation, swapped callees and
altered CFI and exception data.

This does not establish a common build, full data layout or whole-ELF
identity. The out-of-lane deque helper 0x5859230 is a fixed endpoint.
Allocator and panic implementations, indirect callers and other data
remain open. No gate change. The tracker, slab, table and user-map
helpers of the Book probe are fixed endpoints. They receive no same-build identity claim. Next test
the two user-state B-tree tail destinations with the same value layout.
