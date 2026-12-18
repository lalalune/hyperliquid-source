# RE-001 #3906 · Round to User set sequence visitor

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 9da5207ed8. Does the epoch map use the same set cleanup as
the HIP-3 visitor despite its different key?

## Evidence

[rounds.py](rounds.py) checks the ELF VA chains. Reader 0x1f4a3a0
loads round_to_val and initial_round at 0x1f4a843 and 0x1f4a902.
It calls 0x2d672f0 at 0x1f4a654 and 0x1f4a8a5. At 0x2d673e1 this
caller reaches the JSON sequence visitor, .eh_frame range
0x27e8f70..0x27e9276. At 0x2d67525 the same caller reaches the JSON
map visitor 0x27ca2b0. Both paths reach set reader 0x1e2bb70 and
builder 0x2da40b0. The former calls 0x2447f90 at 0x1e2bf06.

At 0x27e90d7 and 0x27e9153 cleanup reads the tree at +8 and advances
32 bytes. The compiled [probe](src/lib.rs) uses the RE-008 Round
newtype and BTreeSet of User. The iterator and drop match the same
targets as the [HIP-3 reader](../RE-001-node115-hip3-sets-27ed200)
and receive no additional credit. The field type is inferred.

## Implementation and comparison

Two clean builds with six codegen units give a single relocation-qualified
comparison and no raw match. 713/774 bytes agree raw and 710/710
outside 16 four-byte PC32, PLT32 and GOTPCREL fields with addend -4.
[census.json](census.json) retains hashes, destinations, CFI and 60
equal LSDA bytes. [The shared check](../RE-001-node115-hip3-sets-27ed200/users.py)
rejects opcode, offset and stride mutations and a builder redirect
that survives masking.

[offline.log](offline.log) also checks tree iteration and drop, vector
cleanup and growth. The element reader is 1133 versus 935 bytes and
builder 850 versus 706. The map sibling measures 982 versus 950.
Next investigate inlining of the JSON key reader. Helpers, other
access paths, full data, vtables, CIE, personality and whole-ELF
identity remain open. No gate change.

## Reproduce

From the root on Linux x86-64. The script prints versions and checks
two locked offline builds with rustc 1.95.0, ThinLTO and overflow
checks. Static only.

```sh
p=research/work-items/RE-001-node115-round-sets-27e8f70
bash "$p/check.sh" >work/round-sets.log
cmp work/round-sets.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
