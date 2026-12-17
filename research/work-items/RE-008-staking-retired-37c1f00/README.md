# RE-008 #3928 — Which retirement record blocks a signer change?

Staking, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision `c6a59cbf82`. All addresses are ELF VAs with exclusive ends.
The [guard analysis](../RE-008-node115-staking-crate-map/protected-signer/README.md)
identifies the policy. Here the second scan is compiled and compared in full.

## Evidence

At 0x3c37a64 the guard calls 0x37c1f00 and reads the tag from its output
at 0x3c37a69, then XORs it with one. Inside 0x37c1f00..0x37c20ea the iterator
discriminant 2 selects the two ring spans. Advancing adds 0x38 to the row
pointer and takes the value at +0x18. The other arm calls 0x37c3db0
and uses the value pointer in RDX. Both paths copy 16 bytes at value+8
and four at value+24. The tree membership test uses 20-byte comparisons
and child pointers at +0xe8. A hit reaches 0x37c1f40, which compares
the same bytes against the address passed in RCX. Equality resumes the
iteration. Inequality copies the owner into output+1 and sets tag 1.
Exhaustion sets tag 0. The payload on exhaustion is unspecified.

Interpreting the arguments as retired signer rows, protected keys and
actor follows the caller and the retirement writer. Neither the key nor
the first eight value bytes are compared. The sequence field models only
that layout. Rows follows the two iterator arms in src/node115-base/src/l1_map.rs.
The code cannot distinguish find from filter followed by next.

## Implementation and comparison

The independent std-only Rust probe needs no Cargo dependencies. A first
build capturing the double reference in the predicate differed in ordering
of the two ring pointer calculations and the protected set load. Loading
the protected reference before the scan reproduces the instruction order.

One new staking FDE, 484/490 raw bytes equal and 490/490 after placement, no masks.
The two object relocations each use S + A - P with A = -4. The PLT32 at
+0xd4 uses the separately registered alloc Iter::next at 0x37c3db0.
The GOTPCREL at +0x155 uses memcmp at 0x64dfb50, checked by GLOB_DAT
and the indirect call at 0x3c35c53. Neither placement reads the operand
being scored. No other data or vtable references appear in the scan.
The CIE matches. FDE span, augmentation and CFI match after excluding
the length, CIE pointer, initial location and trailing DW_CFA_nop padding.
There is no LSDA.

The first rlib build with 16 codegen units emitted a 520-byte iterator
versus 552. The empty return block occurred later. A one-unit ThinLTO
build exposing the standard step as a function pointer keeps it out of
line and reproduces **both** functions together. The pointer export is
only a build constraint. No corresponding node export is inferred.

The tree iterator at 0x37c3db0..0x37c3fd8 matches 536/552 raw and 552/552
after placement. It already has a [sysroot window](../RE-002-node115-sysroot-peer-relocations/README.md).
No extra coverage for it. Its four fields use the separate 20-byte key
iterator at 0x37c5980 as follows, all with addend -4.

| Offset | Kind | Peer instruction | Destination |
| --- | --- | --- | --- |
| +0x20d | PC32 | 0x37c5b78 | 0x646ebd8 |
| +0x213 | GOTPCREL | 0x37c5b7f | 0x64df830 |
| +0x21c | PC32 | 0x37c5b87 | 0x646aa60 |
| +0x222 | GOTPCREL | 0x37c5b8e | 0x64df830 |

The two Location records resolve through RELATIVE entries to the same
navigate.rs path at 0x43a956. Source and target lengths, path bytes and
line/column pairs (534,47) and (161,36) agree. The unwrap_failed slot
resolves to 0x1680c10. The object and target LSDA bytes match over 16
bytes including padding. Iterator CFI matches excluding the frame header
addresses above, the CIE personality displacement and FDE LSDA pointer.
The object frame relocations are checked. The personality implementation
and panic callee body are outside this comparison.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.12,
pyelftools 0.33 and rustc 1.95.0. Only independent Rust fixtures execute.
The cdylib is never loaded. census.json records the object bytes for both
functions, while bodies.bin contains only the placed retirement scan.

```sh
q=research/work-items/RE-008-staking-retired-37c1f00
rustc +1.95.0 --edition=2024 --test "$q/probe.rs" -o work/retired-test
work/retired-test --test-threads=1
python3 -B "$q/census.py"
python3 -B "$q/controls.py"
(cd "$q" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x37c1f00 --stop-address=0x37c20ea artifacts/node/115/hl-node
```

The comparator includes the lane's independent signer probe ELF reader.
It runs the compiler command in census.json in two fresh work directories
and compares sections, relocations and frames. Use --write to regenerate
census.json and bodies.bin. Controls reject shifted and truncated extents,
every single-byte low-bit mutation and an off-by-one destination for each relocation.
Additional builds reverse the actor comparison, inspect the key instead of
the value or move the owner by eight bytes. All must change the extent or
at least one byte outside the original relocation fields.
The fixtures cover wrapped storage, keys differing at the last byte,
self exclusion, tree continuation and exhaustion. They test the model.
The compiled comparison supplies the target evidence.

## Remaining scope

Full caller identity, dynamic memcmp binding, exact retirement metadata,
personality binding and the staking denominator remain open. Next
compare the preceding current-signer conflict scan at 0x3d3b020.
No gate changes.
