# RE-009 · #3910 · Linked checkpoint scanner and restore references

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The two Rust programs and the captured ELF were read as data. None ran.
All four callers retain first-party Storage ownership. This non-UI evidence
adds no registration, disjoint byte credit or milestone claim.

## Results

Starting from [the reference audit](../RE-009-i3910-storage-reference-check/)
at `5a8dd2bcae9754ab69a95107be844da4539a318b`, the same classifier
now accepts 336 of 402 fields across these four existing windows. The
two links resolve 58 of the 74 original differences, including every
restore difference. Two formerly accepted destructor references now fail
the callee check. This leaves 18 differences and 48 writable references.

| Start | Role | Object equal | Linked equal A | Size | Fields | Equal before | Equal now | Cell | Different |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0x25d3f20 | Inlined exact-height selection | 3,069 | 3,072 | 3,467 | 102 | 69 | 79 | 15 | 8 |
| 0x44681e0 | Restore dispatch | 1,981 | 1,984 | 2,434 | 114 | 82 | 105 | 9 | 0 |
| 0x4468e30 | Vector scanner | 2,632 | 2,640 | 2,960 | 84 | 57 | 70 | 9 | 5 |
| 0x59ffa30 | Second inlined selection | 3,137 | 3,154 | 3,467 | 102 | 72 | 82 | 15 | 5 |
| Total | | 10,819 | 10,850 | 12,328 | 402 | 280 | 336 | 48 | 18 |

The executable counts in build A compare the probes' own link addresses
directly. These vary across builds. Both builds agree with #115 at all
10,720 bytes outside the 402 four-byte RELAs, with no instruction
relaxations required. The CIE contents, personality, FDE programs and
exception tables agree for all four callers, including 121 call sites.
The probe's one 3,467-byte function supplies both target selector contexts.
The denominator counts four existing target ranges.

[Home placement](../RE-009-i3910-home-placement/) and
[restore placement](../RE-009-i3910-restore-placement/) previously predicted
all 12,328 placed bytes from separate evidence. The replay checks those
bytes and decodes every field of those predictions against the references
of the new builds. The reference audit also reads the captured operands.
Its classification is a separate test of callee content. No bytes from
the audit's operand overlay enter the proof. No placement is superseded.

## What changed in the links

[scan_inputs.py](scan_inputs.py) composes both contexts from the
[combined scanner](../RE-009-i3910-home-placement-context/). The real
home Display, sorted listing, numeric selector, marker, set formatter and
metadata predicates coexist. Retaining marker preparation and directory
listing keeps both file predicates at 291 bytes. The wrong 221-byte
variants no longer supply the caller references.

One codegen unit in the discovery crate preserves a 100-byte growth helper
for `Vec<&String>`, but an alignment-specialized `finish_grow` still has
206 bytes. A retained vector with 32-byte alignment in an isolated copy
of that crate keeps the generic allocation branches. The scanner then
reaches the 100-byte helper at `0x16a0650` and the 233-byte form at
`0x16a0810` outside their RELAs. The latter's four jemalloc calls resolve
to rallocx, realloc, mallocx and malloc in both links. The aligned type
only tests compiler specialization. It does not imply a corresponding
application type in the node.

[restore_inputs.py](restore_inputs.py) combines the existing dispatch,
typed writer, publication, file copy and marker probes. One link contains
the 834-byte height writer, 648-byte directory copy, 403-byte marker,
281-byte touch, 431-byte file copy, 115-byte diagnostic and both predicates.
The typed writer receives the height as a u64. Keeping a second serializer
and compiling the helper library with 256 codegen units avoids specializing
the writer and copy for this harness alone. The existing recording runner
and synthetic restore fixture remain in the probe. Nothing here establishes
runtime command execution or disk behavior.

All 13 previously different source records now agree. The wrappers and
line padding intentionally use the observed `db/src/db_home.rs` and
`base/src/fu.rs` coordinates. These are reproductions of known coordinates.
Their independent address evidence stays in the earlier placements.

## Exact limits

* In both selectors the four fields at +0x9be, +0xa0b, +0xae1 and +0xb2a
  reference a 938-byte BTree iterator. The vector scanner uses +0x99e,
  +0x9ea, +0xa18 and +0xa6a. The compiled iterator differs at 769 positions
  outside its eight four-byte RELAs. The target helpers are `0x24495b0`,
  `0x3909c40` and `0x51ded00`. The separate [Wave 20 sources](../RE-002-node115-wave20-mono-link/)
  reproduce all three placed bodies. Replay checks their bytes again.
* The 196-byte map destructors at `0x2472d50`, `0x392f780` and
  `0x524ebc0` have matching instruction bytes. Their +98 and +135 call
  operands both lead to the differing iterator in this link. The selector
  field +0xd5c in each context therefore changes from code to callees.
  The scanner's +0xb61 remains in callees. The separate
  [finite destructor evidence](../RE-002-node115-hashbrown-collections-drop-link/)
  independently records the two destinations by whole-body trials.
* The lower selector's +0x14b, +0x73b and +0x8e4 all call the 110-byte
  Anyhow constructor at `0x2a02000`. Its +66 call leads to the 167-byte
  `0x2a020b0`, whose +149 call reaches a 159-byte String message cleanup
  at `0x29e1900`. This build reaches the 90-byte form. The
  [standalone cleanup](../RE-002-node115-hashbrown-anyhow-message-drops/)
  has the matching 159-byte form outside eight RELAs. Its registered
  Rust core ownership stays unchanged.
* All 48 writable fields reach the same base argument cell in each
  executable. The 32 initial bytes, state 3 at +24 and one relative
  relocation at +0 agree with `0x64f01c0`. The initializer is 2,448
  bytes in both links versus 2,364 at `0x1568de0`. Writable state
  remains outside all equal counts.

## Reproduction

[records.json](records.json) contains the compiler and linked caller
bytes, masks, destinations, data pointer slots, unwind hashes and
classification per field from build A. [offline.log](offline.log)
records both fresh offline builds and checks. The repository sources
came from `1a44c5446b56342ae2f52e78b93bf332fdf78dd0`, the Rust packet
inputs and prior placements from `cc170c85c3ed64f37a30721dce4d9e42a4cc7a82`.
The reference code and data are pinned to the audit revision above.
Use Linux x86-64, Python 3.12, Rust 1.95.0, the repository Python
dependencies and a warm offline Cargo cache. Run from the checkout root.

```sh
p=research/work-items/RE-009-i3910-load-reference
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check.py"
for run in a b; do
    nice -n19 bash "$p/build.sh" "$run"
    OPENBLAS_NUM_THREADS=1 nice -n19 python3 -B "$p/check.py" --link "work/load-reference-$run"
done
```

The default replay checks the saved observations against #115, earlier
placements and independent dependency records. As in the reference
audit it trusts the recorded deeper-callee decision until a fresh build.
The link check recomputes those decisions and verifies each linked
destination against the compiler object, including the dynamic slots.
It compares the reference contents across builds while allowing new
link addresses and build IDs. The LLD map alone missed pooled literals
in the first restore extraction. The final extraction also includes the
saved binary codegen units. Eleven controls corrupt a compiler byte,
linked displacement, addend, source line, cache state, nested call,
class, callee digest, field list, LSDA and CFI. Both builds reject all
eleven.
