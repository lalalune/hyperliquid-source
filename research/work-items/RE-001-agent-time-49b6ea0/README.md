# RE-001 #3914 · What does AgentTracker insert at 0x51d37f0?

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [AgentTracker reader](../RE-001-agent-seq-180fd00/)
and [ordered pending-removal probes](../RE-001-agent-pending-3029af0/)
supply the driver and state types. Base a2810ac4bb. The comparisons belong to
vendored-crates and rust-alloc respectively, allocated to l1-shared.
No first-party byte or gate change.

## Target observations

ELF virtual addresses, exclusive ends. The direct path rechecked in
[offline.log](offline.log) is 0x4a92560 → 0x4adde80 → 0x4ed9ac0 →
0x4bc9c30 → 0x49b6ea0. Each of the four call sites is checked in
its containing FDE. The last edge also resolves to the same compiled
symbol in the new probe. The 2,994-byte outer pair reader alone admits
the [earlier Token model](../RE-001-node115-l1-user-inserts/).
The nested set supplies a stronger discriminator.

* At 0x49b72a4 a direct call goes to 0x57d6550. The wrapper loads
  Address (7 bytes) and tail-calls 0x47c3d50. At 0x49b7393 a call
  goes to 0x4e36ad0. It loads Time (4 bytes) and tail-calls 0x47ca760.
  Both 17-byte wrappers and their constants match the new probe.
* At 0x49b7871 the reader calls 0x51d37f0. At 0x51d3836 the insertion
  loads R12 from 0x64dfb50, a GLOB_DAT relocation for memcmp. At
  0x51d386d the length is 20. The call at 0x51d3875 compares the
  incoming prefix with the stored prefix. Only equality reaches the
  signed comparison at offset 20 (setl/setg), then the unsigned words
  at 24 and 28 (seta/sbb). The stride at 0x51d38c3 is 32 bytes.
  The complete key order is thus address bytes, signed i32, u32, u32.
* The call at 0x51d39b0 reaches 0x4c8d9d0, the recursive tree insertion.
  The allocation failure path, capacity assertion and node.rs:670:9
  Location are checked. The first two paths out of the reader above
  and the field bytes are retained in [census.json](census.json).

## Inference and limitations

These independent observations support User → BTreeSet of (Address,
Time) for the pending field. Date, seconds and nanoseconds are the
probe's interpretation of the three words. The original declaration,
timestamp parser and time invariants remain unknown. The reused state
library has a partial date parser. The two outer map visitors at
0x4ed9ac0 and 0x4ed80f0 remain unmatched. No reader or helper
contributes a second registration through this packet.

## Implementation and comparison

[build.sh](build.sh) declares the outer Time newtype in the reader crate,
retaining the imported InnerTime. The previous imported Time control
yields 5,364 bytes. At +1256 it supplies the length and at +1272 a
pointer before the call. The local wrapper moves those arguments to
the 17-byte callee. Independently, [key.rs](key.rs) invokes the library
set insertion with the imported Time. Its LLVM inline threshold is 325
for both the rlib and ThinLTO driver. This reproduces the root allocation
in the insertion. The reader build instead emits a 389-byte insertion
calling VacantEntry::insert_entry. Neither setting establishes production
flags. There is no combined-link claim.

| FDE | Bytes | Raw equal | Equal outside fields | LSDA bytes |
|---|---:|---:|---:|---:|
| [0x49b6ea0,0x49b8388) | 5352 | 5080 | 5060 | 124 |
| [0x51d37f0,0x51d3a67) | 631 | 603 | 603 | 0 |
| [0x4bc9c30,0x4bca7e2) caller | 2994 | 2853 | 2846 | 48 |
| [0x4c8d9d0,0x4c8e393) recursive helper | 2499 | 2339 | 2339 | 60 |

Only the 631-byte insertion contributes a registration. The
[parallel comparison](../RE-008-alt-pair-contexts/) at a9621e9c2e
registered 0x49b6ea0 before integration with the same source-body
digest. Its independent comparison remains here as uncredited_reader.
The insertion begins at offset 5352 in bodies.bin. Both builds agree on
the complete post-ThinLTO STT_FUNC bytes. [verify.py](verify.py)
compares them to decoded unwind extents and checks CFI after pointer
fields and exception tables. The recursive helper has four extra
source CFI NOP bytes. Only the 73 and 7 emitted four-byte PC32, PLT32
and GOTPCREL fields are masked for the first two rows. Addends are -4
except for the reader's two table offsets +212 and +614 (896 and 968).
All three reader jump tables agree. Checks include four decoder
Location suffixes with exact line/column, the short-read string and
the tuple expectation vtable layout and target method. Full vtable
identity, GOT function bodies and independent data placement are open.

The direct comparison matches 17 of 19 internal reader helpers.
The tree destructor at 0x5246b60 has 14 differing bytes in two MOV
pairs. The insertion matches separately as described above. The
Address and Time tail destinations measure 816 vs 821 and 730 vs
742 bytes. Next resolve these two nested newtype handlers while
retaining both wrapper matches.

Independent controls flip unmasked entry, call, length, comparison
and stride bytes. Removing a required call field fails. Flipping a
masked displacement passes the byte check and fails destination equality.
The reader control keeps its original extent and body hash. No captured node or
linked probe is executed.

## Reproduce

Repository root on Linux x86-64, Python 3.12.3, pyelftools 0.33,
GNU binutils, rustc and Cargo 1.95.0. The earlier builds supply the
offline locked dependencies and allocator driver. The library uses
opt-level 3, overflow checks and 8 codegen units. The driver uses
2 units, ThinLTO, save-temps and linker true.

```sh
p=research/work-items/RE-001-agent-seq-180fd00
q=research/work-items/RE-001-agent-pending-3029af0
d=research/work-items/RE-001-agent-time-49b6ea0
for label in l1visit84a l1visit84b; do
    bash "$p/build.sh" "$label"
    bash "$q/build.sh" "$label"
    bash "$d/build.sh" "$label"
done
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B "$d/verify.py" work/l1visit84a work/l1visit84b >work/time89.log
cmp "$d/offline.log" work/time89.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$d" --verify
readelf -Wwf artifacts/node/115/hl-node | grep -E 'pc=000000000(49b6ea0|51d37f0|4bc9c30|4c8d9d0)'
objdump -d -Mintel --start-address=0x51d37f0 --stop-address=0x51d3a67 artifacts/node/115/hl-node
```
