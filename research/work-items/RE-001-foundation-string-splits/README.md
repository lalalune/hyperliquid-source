# RE-001 #3906 · Two recursive tree insertions with inline string cleanup

Foundation, rust-alloc dependency. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 6a4c4dbb14. Which value layouts explain the full split
paths called by the [previously rebuilt vacant entries](../RE-002-node115-alloc-p03-entry-layouts/)?

## Evidence

ELF virtual addresses with exclusive ends. Each compared target is one
complete .text FDE and each candidate one post-ThinLTO STT_FUNC.
Each recursive body has one layout peer in the FDE scan and one direct
caller in the E8/E9 scan. The PLT32 relocation in each compiled caller
names the corresponding insertion symbol in the same build.

| Model | insert_recursing range | Direct call | Raw equal | Outside fields |
|---|---|---|---:|---:|
| 120-byte value | 0x1c93e40..0x1c9533a | 0x26dd8bb | 5198/5370 | 5198/5198 |
| 128-byte value | 0x1c98c40..0x1c9a1c1 | 0x26d7a5b | 5317/5505 | 5317/5317 |

At 0x1c93e5a the count comes from +0x58a. The multiplication at
0x1c93fd5 has stride 120. The allocation sizes at 0x1c9410d and
0x1c94930 are 1424 and 1520 bytes. The second routine loads the
count at +0x5e2 at 0x1c98c5a and shifts by seven at 0x1c98ded.
The sizes at 0x1c98f0f and 0x1c99760 are 1512 and 1608 bytes.
Both size differences fit twelve child pointers. Both paths include
six calls through the sdallocx slot at 0x64df4a0. The only PLT32
reference in each recursive body is _Unwind_Resume.

## Comparison and interpretation

[build.sh](build.sh) instantiates the MIT L1Map insert and entry
specialization with a u64 key and either the [TWAP layout](../RE-001-foundation-insert-2dc6610/main.rs)
or the [tagged layout](../RE-001-foundation-tagged-tree/value.rs).
The models put String at offsets 16 and 80 respectively. They explain
where cleanup reads the fields. Application type names and the other
fields' meanings remain unproved.

[census.py](census.py) reuses the [record insertion](../RE-001-foundation-insert-recursing/)
object and data checks. Of two new ranges, zero are identical raw,
two are relocation-qualified and zero unmatched. All 10,515 bytes
outside 90 four-byte operands agree. Only compiler relocation fields
are masked. Each body has 13 PC32 and one PLT32, plus 29 or 33
GOTPCREL, all with addend -4. The checker verifies each linked
destination, the three dynamic import names, allocator and panic
slot destinations, assertion bytes, source coordinates and path
pointers. The CFI programs and 84 LSDA bytes per insertion agree.
[offline.log](offline.log) retains the raw results and controls.
[census.json](census.json) includes the full difference offsets,
relocations, compiled object hashes and negative build results.

The previously registered caller bodies at 0x26dd870 and 0x26d7a10
retain their archived hashes. They agree at 401/433 and 391/423
bytes raw and at every byte outside their eight fields apiece.
Both have four extra CFI padding bytes in the objects and identical
28-byte LSDA payloads. Neither adds coverage here.

Lowering the import limit from 100 to 10 changes the recursive
extents to 5198 and 5381 bytes. The first number happens to equal
the raw match count above. The short body fails the length check.
For each positive body and both callers, reject a bit flip at every
bit position, either one-byte shift and length changes of one byte
in either direction. Independently redirect each operand and require
the destination check to reject it even when masked bytes still agree.

## Reproduce

From the repository root on Linux x86-64, CPUs 0–4, rustc 1.95.0
(59807616e, LLVM 22.1.2), Python 3.12.3 with assertions, Capstone
5.0.7 and pyelftools 0.33. Sysroot only. ThinLTO, opt-level 3,
overflow checks, 256 requested codegen units, no linking or target
execution. Compare the 26 downstream probe object hashes per layout
across two clean builds.

    p=research/work-items/RE-001-foundation-string-splits
    d=$(mktemp -d work/string-splits.XXXXXX)
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d" > "$d/replay.log"
    cmp "$p/offline.log" "$d/replay.log"
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    objdump -d -Mintel --start-address=0x1c93e40 --stop-address=0x1c9533a artifacts/node/115/hl-node
    objdump -d -Mintel --start-address=0x1c98c40 --stop-address=0x1c9a1c1 artifacts/node/115/hl-node

Use --write on the census command to regenerate the archive. Register
with python3 -B "$p/register.py" and run make catalogue. The allocator
is a model. Runtime import implementations, allocator and panic bodies,
indirect callers, full exception metadata and final link remain open.
No vtable binding is required by the observed fields. No gate changes.
Next compare the caller's entry construction and cleanup under a
shared build with the corresponding tree loader.
