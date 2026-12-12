# RE-002 · Reconstructing Rust core sorting calls in node #115

Can independently identified imports and call edges account for the complete
instruction bytes of optimized sorting functions? For 660 registered Rust core
functions they do. The linked source matches all 896,587 bytes with no mask.
The unlinked objects agreed at 879,352 positions. These functions belong to the
Foundation dependency census for Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Rust core method | Complete FDEs | Raw equal before | Raw equal after |
| --- | ---: | ---: | ---: |
| drift::sort | 369 | 646,088 | 659,783 |
| insertion_sort_shift_left | 170 | 52,942 | 53,788 |
| small_sort_general_with_scratch | 93 | 163,981 | 166,489 |
| sort4_stable | 20 | 9,293 | 9,447 |
| sort8_stable | 8 | 7,048 | 7,080 |

The [placement results](linked-comparison.json) extend the original
[collections census](../RE-002-node115-collections-monomorph-census/census.json)
by its existing window IDs. The suffix of each ID is the function's original
hexadecimal ELF virtual address. The results include each original source
symbol, byte offset in [the linked source](linked-code.bin), extent, hash and
control result. The original census supplies the unlinked template and target
interval for each ID. The replay checks those intervals against fresh unwind
records. The baseline commit is `1be086991fa0c2cfed7c72961074473ba3140f56`.

## How each displacement was recovered

The locked [source harness](../RE-002-node115-collections-monomorph-census/harness)
emits ThinLTO objects containing full Rust core methods. Each admitted source
section has a FUNC covering its complete length. The replay reads symbol names
from the object relocation table and checks all offsets, kinds and addends
against the original census. The 71 selected source templates contain 4,328
relocation occurrences across the 660 placements. Each field starts at zero in
the object. All use the x86-64 signed little-endian 32-bit displacement
`destination + addend - field VA`, with addend −4. The destination is determined
before comparing the resulting function to its target bytes.

* The named ELF GLOB_DAT entries identify 1,809 memcmp operands through
  0x64dfb50 and 849 memcpy operands through 0x64df508.
* The [published sysroot census](../RE-002-node115-std-census/README.md)
  supplies the source for panic_on_ord_violation. Its unmasked instructions and
  extent have a single matching FDE, at 0x1686060. Its unique relative GOT
  relocation at 0x64dfb58 binds 101 operands. The helper serves as an address
  witness and receives no additional byte credit.
* The _Unwind_Resume JUMP_SLOT and corresponding indirect jump identify the PLT
  entry at 0x63f0a50. This resolves 93 PLT32 operands.
* A separate quicksort function supplies each of the other 369 GOT addresses.
  Each rebuilt drift routine refers to a specific quicksort symbol four times.
  The corresponding compiled quicksort routine has a direct relocation back to
  that same drift symbol. The replay verifies the quicksort body's unmasked
  bytes against its own complete FDE, follows its direct call back to the drift
  address, then locates the unique relative GOT entry for that quicksort FDE.
  The 1,476 resolved drift operands receive no input from their original target
  displacements. For example, the call field at 0x14d930d in the separate
  quicksort function at 0x14d8d70 names 0x14f0c90. Its caller's GOT entry at
  0x64e0328 establishes all four references in the rebuilt drift function.

The 369 distinct quicksort witnesses receive no comparison credit here. For
215 of them the original census deduplicated several byte-identical templates
under a different representative symbol. The replay keeps all compiled aliases
and requires both relocation directions to name the same pair. Matching code
does not uniquely establish the application's original generic type arguments.

## Controls and unresolved cases

Redirecting one symbol in every placement to a different actual GOT slot broke
all 660 comparisons, changing 5,153 byte positions. In drift functions the
control redirects all four quicksort references. The replay also rejects
ambiguous helper slots and nonzero source fields. No captured code executes.

The 156 excluded IDs are retained in the report. For 132 drift functions the
full reciprocal source pair was unavailable. Of these, 0x2ed2080 and its
candidate witness at 0x2eef110 have the right call geometry but name different
generic instantiations in the rebuilt objects. The other 24 exclusions need
independent placements for local sort4 or sort8 helpers. Those relationships,
the remaining Rust core functions, exception metadata and the whole node link
remain open.

## Offline reproduction

Use Python 3 and rustc/Cargo 1.95.0 (59807616e, LLVM 22.1.2) with the original
workspace lockfile and cached crates. The script calls the existing census
builder with save-temps, x86_64-unknown-linux-gnu, release optimization level 3,
overflow checks and ThinLTO. Its compiled Rust core output retains the
[Rust copyright](../RE-002-node115-std-census/rust-COPYRIGHT) and
[MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).

```sh
packet=research/work-items/RE-002-node115-core-sort-link
python3 -B "$packet/rebuild.py"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -m unittest tests.test_collections_monomorph_census_115 -v
```

The replay compares both artifacts byte for byte. The linked source SHA-256 is
`984126f7dd3bf0d3e0f5e26955cf2148929c006c2579fe6577bb08117e6da505`.
The report SHA-256 is
`7eb872ae8d3f9ba271cfd33fcd747ddd02e1b99ac4dfc39320c91d5ce8da6afe`.
