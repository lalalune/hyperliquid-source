# RE-012 #3921 · Which fields survive the openOrders in-place conversion?

Info API, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 7e58ad6ddb. Static ELF VAs with exclusive ends. No captured
executable or compiled probe ran.

## Evidence

The [shared query](../RE-012-info-open-orders-115/) supplies full rows.
The success path after 0x297af05 sets up a 168-byte iterator and calls
0x231da00 at 0x297af47. That collector loads slot 0x64e4fc8 at
0x231da5d and calls through r14 at 0x231daa2. Its R_X86_64_RELATIVE
addend identifies 0x2f142a0. The conversion moves the first String,
then copies the following fields. The [reply packet](../RE-012-i3929-open-orders-reply/)
and the two row serializers support the inferred names.

| Input offset | Output offset | Interpretation |
|---:|---:|---|
| 0 | 0 | coin owner |
| 96, 104 | 24, 32 | limit price, size |
| 112, 120 | 40, 48 | order ID, timestamp |
| 136 | 56 | original size |
| 144, 147 | 64, 65 | side and reduce-only bytes |
| 148 | 66 | optional client ID, 17 bytes |

At 0x2f1430e the converter releases the second String if allocated.
The children at +48 go through 0x2eea880 before the allocation is
released. The remaining String at +72 is freed on normal return and
during unwind. The loop in the caller advances the source before
conversion and the destination by 88 after the write. Equal begin
and end pointers skip the map loop. The capacity calculation divides
the old allocation size by 88. The remainder controls shrinking.
With 11 full slots the 1,848 bytes hold exactly 21 compact slots.
With one full slot only 88 of 168 bytes are needed. An allocation
failure reaches 0x64df490. A conversion unwind uses 0x2775b70 to
drop initialized destinations and 0x28287a0 to drop remaining inputs.

## Implementation and comparison

[rows.rs](rows.rs) projects owned fields and uses Rust's consuming
map and collect. Compile-time checks fix the observed offsets and
strides. The field types model these accesses. Source declarations,
all valid discriminants and the original compiler profile remain
unknown. [census.py](census.py) follows actual object references
from the compact probe. [census.json](census.json) preserves full
bytes, hashes, RELA records, unwind data and controls. [bodies.bin](bodies.bin)
contains the two unlinked sections.

| Whole FDE | Raw equal | RELA fields | Placed equal | Unique among |
|---|---:|---:|---:|---:|
| 0x2f142a0..0x2f143a5 | 229/261 | 8 | 261/261 | 92 |
| 0x231da00..0x231dc81 | 586/641 | 15 | 641/641 | 82 |

The second body is a rust-alloc dependency. Only the converter earns
first-party credit. The same-size single-start FDE scan skips only
the four bytes of each GOTPCREL and PLT32 field. Placement uses the
verified slot or destination minus four minus field VA. Every byte is
then checked. All 810 single-bit tests outside the fields and 23
one-byte destination shifts fail. Both codegen controls retain the
261-byte extent and the same relocations. Substituting +128 for +136
gives one placed difference. Declaring the compact fields in physical
order and using repr(C) moves the side store and gives 23 differences.
Neither root has direct vtable references.

For both roots, the complete 32-byte CIE at 0x103d604 agrees after
placing one PC32 field at +19. The object references rust_eh_personality
through a pointer. The linked slot at 0x64efa28 has relative addend
0x5cad7b0. The FDE references to the CIE, code and LSDA resolve as
expected. Each object FDE has four extra trailing zero CFI bytes and
a different length. The complete object LSDA sections agree at
0x291934 and 0x20dcd0, including the two and nine call sites
respectively, action bytes and trailing padding. The comparison
does not establish the implementation of the personality routine.

Five earlier helper windows also place fully in this build. They
are the two in-place guards at 0x2775b70 and 0x2302070, the input
iterator drop at 0x28287a0, the children loop at 0x2eea880 and its
recursive drop at 0x2ee7a10. None is counted again.

## Gaps

The compiled input-side destructor outlines Vec drop and measures
196 versus 297 bytes at both 0x277fc00 and 0x230af10. The shared
query packet separately matched these targets with its own objects.
Those objects are not substituted here. The full unequal comparisons
remain in the report. The extra CFI padding, allocator internals,
linked exception metadata, full request handler and reply behavior
remain open. No gate change. Next match the 365-byte caller at
0x297ae90 including its oversize-name error and string cleanup.

## Reproduce

Use fresh directories from repository root with cached dependencies.
[build.sh](build.sh) uses an existing locked Jemalloc harness, rustc
1.95.0, opt-level 3, checked overflow, and five codegen units in the
rlib and ThinLTO staticlib. See [offline.log](offline.log) for both
object manifest hashes, tool versions and comparison output.

```sh
set -eu
p=research/work-items/RE-012-info-compact-orders-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
rustfmt +1.95.0 --check --edition 2021 "$p/rows.rs"
for d in work/i78/F work/i78/G; do
    bash "$p/build.sh" "$d"
    (cd "$d" && sha256sum -c rows.sha256)
    python3 -B "$p/census.py" "$d"
done
diff work/i78/F/rows.sha256 work/i78/G/rows.sha256
```
