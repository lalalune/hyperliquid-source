# RE-001 #3929 ABCI leaf visitors at 0x41d6980 and 0x4507070

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and caller snapshot `a9c19473ef9576689483f4613553c7abb11752a4`.
Static comparison only. No acceptance changes.

## Evidence

The ABCI mapped inventory cites these two starts. The
[unit pair](../RE-009-node115-root-slot1-unit-pairs/README.md) and
[variant](../RE-009-node115-vtg-p-variants/README.md) paths identify
the visitor slot. Searching every complete .text FDE with two independently
compiled Rust symbols finds **19 extents uncompared at the caller snapshot**. Each
has at least one call or descriptor LEA from a registered ABCI FDE.
[census.json](census.json) lists all 169 such sites from the pinned
fp-abci shard (caller start, instruction VA, descriptor VA or direct call),
72 relocated descriptors (base, size, alignment, constructor), target bytes,
FDE bytes and raw differences. Addresses are ELF VAs, ends exclusive.
For example 0x26684dc loads 0x643df10, whose +24 visitor is 0x141b610.
This supports ABCI attribution even for copies outside the mapped set.
A descriptor use does not prove a dynamic invocation.

* Twelve 12-byte visitors ignore the first argument. Only a destination
  tag equal to i64::MIN makes zero minus the tag overflow. The shifted
  status is then 4, otherwise 0. Nine have size-zero, align-one descriptors.
  0x23924f0, 0x2b81650 and 0x4ff2800 have direct caller evidence only.
* Seven 35-byte visitors return zero on the other tags. On the leaf path
  they pass destination +8's pointer and source words +8 and +16 to
  0x141a8c0, returning 4. The writer stores the byte count at 0x141a8e8
  before copying the bytes. A String prefix models just these reads.
  Descriptor sizes 24 and 32 preclude inferring a single concrete type.

## Reproduce

From repository root, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33,
rustc 1.95.0 (59807616e). The comparison builds visitors.rs twice with
`rustc +1.95.0 --crate-type lib -C opt-level=3 -C overflow-checks=yes --emit=obj`
and requires identical objects. No dependencies or linker. The pinned
caller commit must be available locally.

```sh
d=research/work-items/RE-001-node115-abci-leaf-visitors
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

For regeneration use `python3 -B "$d/census.py" --write`.

## Implementation and comparison

Two compiled bodies (47 B), 19 distinct target intervals (389 B), 361 raw
equal bytes. Twelve raw matches and seven relocation-qualified matches.
Only object R_X86_64_PLT32 at +24 (4 bytes, addend -4) is masked. The
decoded destination must independently equal 0x141a8c0 in every copy.
Changing the displacement by one bit survives masking but fails that check.
Truncation and a first-byte flip fail on every interval. CIE records match
exactly and all FDEs match excluding the CIE pointer and initial PC (bytes
4 through 11). No LSDA. No target operands are placed into the object.

The buffer and append implementation in visitors.rs are projections.
The compiled helper is not claimed equal to the 311-byte target writer.
Its growth path, backing buffer layout, descriptor constructors, data and
whole-program linkage remain open. See RE-009-node115-abci-low-root-writers for the separate 0x141a8c0 comparison.

At integration on c295a14cf1 the seven string visitors already had
comparisons from RE-009-node115-abci-low-root-writers and exact copies.
All twelve empty visitors are registered at 83107a56f1. The tracker
packet owns 0x4d3f7f0 and d1027405f6 registered the eleven identical
copies. Their shared compiled symbol has no relocation or external
reference. Keep this independent comparison and the caller holdout
without adding any registration. Next trace the callers of the three
descriptor-free copies into root dispatch.
