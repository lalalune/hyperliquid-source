# RE-010 #3925 | VaultRelationship byte-sequence visitors

Vaults, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 92966d3548 plus the lane's RE-010-i3925-vaults-visitors. The question
is whether the third byte reader inlines the seed used by the first two.
These are three disjoint .text FDEs, in ELF virtual addresses with exclusive ends.

| Caller | Reader range | Object equal bytes | After placement | Slots |
| --- | --- | ---: | ---: | ---: |
| 0x1994cc0 | 0x2863d20..0x2863eae | 347 | 398 | 13 |
| 0x31bebb0 | 0x4445240..0x44453ce | 348 | 398 | 13 |
| 0x4add620 | 0x4d62e90..0x4d6311a | 562 | 650 | 23 |

All three 2,137-byte callers have direct calls at +0x135, +0x1fe and +0x534
to the corresponding map, normal sequence and byte-sequence visitors. The
three existing entries retain their prior candidates, including the 650-byte
RE-001-node115-l1-vault-reader comparison from 3a5518c7df. No helper, data, frame or caller bytes are
counted. No gate change.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.12.3,
pyelftools 0.33, Capstone 5.0.7 and rustc 1.95.0 (59807616e). Use empty
output directories and the same source paths for each pair. No captured
executable or resulting harness is run. The implementation is the independent
RE-008-alt-oracle-hip3-template harness, especially l/src/trackers.rs lines
238–247 and its lockfile. The second profile copies that workspace and the
licensed vendored Serde sources under work/. prepare.py leaves imports intact.

```sh
set -e
base=research/work-items/RE-008-alt-oracle-hip3-template
d=research/work-items/RE-010-i3925-vaults-byte-seq
(cd "$d" && sha256sum -c MANIFEST.sha256)
(cd "$base" && sha256sum -c MANIFEST.sha256)
python3 "$d/prepare.py" work/v12
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
for i in 1 2; do
    export CARGO_TARGET_DIR=$PWD/work/v11/b$i
    (cd "$base/harness" && cargo +1.95.0 build --release --offline --locked -j 4)
    export CARGO_TARGET_DIR=$PWD/work/v12/b$i
    (cd work/v12/trial && cargo +1.95.0 build --release --offline --locked -j 4)
done
python3 "$d/check.py" work/v11/b1 work/v11/b2 work/v12/b1 work/v12/b2
```

Each pair must give identical linked images, object bodies, relocations and
frames. Image hashes in offline.log are build-path specific. The replay
compares records.json and placed.bin, generated initially with --write.
Use --register then `make catalogue` to replay registration in fp-vaults.
The first pair reuses the builds for RE-010-i3925-vaults-visitors.
The second uses the same opt-level 3, overflow checks and ThinLTO with
inline(always) on the primitive deserialize_any and SeqDeserializer
next_element_seed, and inline on the default visit_u8. This is a codegen
experiment. The original compiler annotations remain unknown.

## Observations and inference

The two source symbols are visit_seq over SeqDeserializer of copied u8
slice elements with rmp-serde errors. Each post-ThinLTO STT_FUNC covers
a full linked FDE. Ignoring exactly four bytes per PC32, PLT32 or GOTPCREL
object relocation gives two FDE hits for 398 bytes and one for 650.
The first two bodies and relocation lists also reproduce the prior census.
The two length-error edges and variant-index diagnostics remain in both
shapes. The 650-byte shape includes the Normal, Child and Parent error paths
otherwise reached via the 353-byte seed. An intermediate build forcing
the seed and primitive forwarding along with a struct-specific visit_u8
produced 667 bytes with different stack temporaries. The 653-byte build
with just the sequence and struct-specific inlining retained a call at
relocation +373. Neither failed build receives comparison credit.

The script recomputes destinations with all 49 tested displacement fields
zeroed. Selection rules were developed after inspecting #115. Neighboring
layout is an inference checked by the final byte comparison.

* Sibling readers at 0x2863fa0, 0x44453d0 and 0x4d63120 provide the enum
  and NormalChild strings, zero-sized expected vtables and invalid_length
  functions. Their calls and LEAs select the matching custom and Display
  functions. The index string immediately before NormalChild has a unique
  length-24 RELATIVE-backed slice per pool. A nearby 16-byte, align-8
  expected type has a 23-byte method matching outside its own relocations.
* Exactly one 353-byte FDE per first and second region references all three
  enum and variant strings. Those functions at 0x233e360 and 0x3b6de70
  supply the overflow locations. The latter differs at offsets 137, 145,
  215 and 223 outside relocations, in argument registers. The former matches
  under its relocation mask. Neither is registered here.
* In the third region the zero-sized Parent vtable at 0x649a7d8 resolves
  to a 25-byte method naming the Parent struct variant. The sole nearby
  Serde value.rs location at 0x649cef8 has line 1096, column 17. The
  temporary source has two added attribute lines, so the build reports
  1098, column 17. This data difference is retained. The unit visitor
  at 0x579d860 matches the first build's 108-byte visit_u8 under masks.
  Of seven hits only this one uses both the region's formatting functions
  and a vtable method naming a unit variant. The second build's local
  105-byte callee differs. The code placement does not close that helper.
* Unique masked Unexpected display and overflow panic bodies resolve the
  two RELATIVE-backed GOT entries. Formatting literals are unique. See
  records.json for helper candidates, per-symbol offsets, addends, selected
  destinations, target frame records and raw frame bytes.

## Controls and limits

Computing S + A - P from the compiled objects improves 1,257 of 1,446
matching bytes to 1,446 with no masks. Each placed body has one exact
equal-length FDE hit. The CIEs agree and the complete FDEs agree after
recomputing their CIE back pointers and PC-relative starts. None has LSDA.
Shifted starts, shortened extents, flipped non-relocation bytes, another
region's expected vtable and perturbed destinations all fail. The result
does not establish helper or data identity, all incoming edges, whole-ELF
layout or a complete vaults denominator. Next compare the argument lowering
of the 109-byte unit visitor at 0x3b6a7e0 with the 108-byte variant and
recheck 0x3b6de70.
