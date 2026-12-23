# RE-012 #3921 Info API role cache put

Linux x86-64 #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f1e8ee617e8ad2b98a804ca7bdc2d5de627ba0ff. Component info-api.
The sibling info-api-role-writeback traced the value into this call.
The catalogue already includes peek and the map helpers. This packet
compares the complete intervening update function.

## Reproduce

From repository root on Linux x86-64 with Rust 1.95.0, GNU binutils
and the cached dependencies of the existing Wave 21 hb16 harness
(lock SHA-256 c546dbbcf570269181e4e831a0ef14f8cf4c5758939b9f5fcee5751c2c02404b)

```sh
make fde-index
d=research/work-items/RE-001-node115-role-cache-freshness/info-api-role-put
for r in a b; do bash "$d/build.sh" "work/put/$r"; done
python3 "$d/compare.py" work/put/a work/put/b
```

Use fresh output roots. build.sh uses the locked manifests with this
packet's independent Rust inputs, ThinLTO, release overflow checks,
jemalloc and saved objects. No captured code or built driver runs.
lru 0.16.3 (MIT) and hashbrown 0.16.1 retain upstream licensing.
The build driver uses an unbounded cache only to instantiate methods.
The capacity in the node is outside this claim.

## Evidence

ELF VAs throughout. offline.log retains FDE rows, caller bytes, both
compiler sections, target bytes, differences and relocation records.
The request update at 0x2a5d328 calls 0x24a5e80..0x24a619c.
The model hashes one 20-byte write. A five-value tag at value +20
and 20 payload bytes give a 48-byte aligned-to-eight record.
No meaning assigned to trailing padding or inactive payload.
On replacement 0x24a6015 swaps values and 0x24a6047 splices the
entry to the front. On a full miss 0x24a5ec2 uses tail.prev and
removes its key. Both new-key paths attach at 0x24a6128 and write
5 at output +44. The caller tests this byte at stack +0x94.
This explains put semantics including absence of a returned evictee.

An exploratory standalone rustc -O -C overflow-checks=yes --emit=obj
library build had an 810-byte body including allocator shim calls.
The two final builds agree on 796 bytes. 742 agree before placement.
All 14 PC-relative fields use S + A - P with A = -4. PLT destinations
use the registered hashbrown-wave21-link remove_entry and insert.
GOT slots are selected by unique ELF RELATIVE referents in .got
using the existing foldhash seed and peek links, jemalloc malloc,
allocation error, unwrap and overflow entries in docs/PROGRESS.md.
Location records use line/column and checked vendor suffix at known
target addresses. This is conditional on target layout. The local
registry path lengths differ from the target vendor paths. No claim of
descriptor byte equality or independent recovery of linker placement.

The placed result matches all 796 bytes with no mask. Both runs reject
14 shifted destinations and 796 single-byte mutations each. Base make
doctor reported analysis ready. make verify failed on the unrelated
src/node115-frame-stream/src/lib.rs packet digest and make catalogue-check
at tools/byte_progress.py:390 on unpinned comparison evidence.

Controller candidate for one vendored lru window at 0x24a5e80, length
796, placed hash 08023b935c99763c549fbf0bc36d4beae769bad7d19e69d42b019bd84603f45f.
No new first-party bytes, gate, vtable, whole ELF or helper body claim.
Next connect peek and put to the asynchronous user-role request and
check eviction across suspended refreshes.
