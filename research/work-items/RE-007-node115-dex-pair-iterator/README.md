# RE-007 · #3920 · #11364 · Price-pair writers, iterators and unwind tables

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Result

A single probe with both state layouts reproduces eleven complete target
ranges. Six distinct compiled functions cover those ranges. All 5,253
bytes outside the 62 four-byte relocations compare equal in both the
post-ThinLTO objects and the linked probe. Of the 5,501 target bytes,
5,274 equal the unlinked bytes and 5,273 equal the linked bytes before
normalization. All eleven CIE, call-frame and exception records match
under the pointer rules below, including the final padding bytes.

The two collectors call **different copies** of the mutable iterator.
The earlier [setter investigation](../RE-007-node115-dex-registry-set-price-pair/README.md)
names 0x4e19e90 for both. The signed call displacements at offsets 78
and 497 of the first collector both give 0x262ec80. The complete paths
are as follows. Each address names the start of a checked FDE.

| Writer | Collector | Iterator called twice | Reserve | Finish growth | Unresolved continuation |
| --- | --- | --- | --- | --- | --- |
| 0x2bf2a60 | 0x234d370 | 0x262ec80 | 0x231e050 | 0x231dc90 | 0x2beecd0 |
| 0x54cf1b0 | 0x5b97860 | 0x4e19e90 | 0x5963a10 | 0x5963650 | 0x54cae80 |
| 0x54cf3c0 | 0x5b97860 | 0x4e19e90 | 0x5963a10 | 0x5963650 | 0x54ca6b0 |

Each writer has its collector field at +472 and its continuation field
at +208. Each collector calls reserve at +791. Reserve calls the growth
helper at +96. The probe resolves those eleven internal call sites to
its own compiled functions. The raw target and probe displacements remain
in the compared images. frames.json records their destinations separately.

## Layout and compilation

The Rust probe uses the layouts from the setter investigation and the
[iterator model](../RE-007-i3920-dex-pair-target-collect/README.md).
The compact writer visits +0xbf0, +0x4088, +0x3dd0 and +0x3e88.
The third writer shifts these fields by +0xb70. Kind 1 collects the
state field and each row pair at +0x38 before writing. The small-map
stride is 304 bytes. A method on the map returns the projected mutable
iterator. The test checks both layouts, both map representations, four
selectors and five sizes. It checks the selected bit patterns, untouched
fields and keys, including a NaN payload and negative zero.

The probe builds with rustc 1.95.0, ThinLTO, overflow checks and 16
release codegen units, overridden to five for dex_pair. This is a
reproducing configuration. In exploratory builds of the two-layout
model with 16 and four units, the collector and iterator each differed
by FDE padding. The comparison retains every padding byte. The choice
of five units does not identify the original build settings.

## Comparison and limits

The mask consists solely of four-byte PC-relative, PLT and GOT fields
from the emitted relocation tables with addend -4. All four dispatch
arms are compared relative to the corresponding writer. The object
operand check verifies the referent classes. The linked check resolves
the internal calls, GOT slots and jump tables. The final continuations
are stand-ins. The remaining allocator, panic and runtime bodies and
referenced data require their own comparisons.

The existing unwind reader resolves the CIE personality and LSDA type
pointers by name, clears the CIE personality and FDE LSDA pointer fields,
and compares the range, CIE, CFI, LSDA bytes and decoded exception sites.
The two collector tables have a landing pad at +937 for [493, 795).
The two iterator tables have a landing pad at +611 for [583, 596).
Header rows record their index, signed function and FDE deltas and table
base. Both images have strictly increasing lookup keys pointing to the
parsed FDEs. The absolute placement and complete header sequences differ.

These functions already have byte windows. This packet adds cross-call
and unwind evidence without registering duplicate ranges or changing
any acceptance gate. The names and stand-in state fields are inferred.
No captured executable was run.

## Reproduce

Use Linux x86-64, rustc 1.95.0, GNU c++filt, pyelftools and the pinned
local vendor directories. From the repository root, run the commands
below. The rebuild checks two new Cargo homes against the saved evidence.
The default replay requires only the static inputs.

```sh
p=research/work-items/RE-007-node115-dex-pair-iterator
python3 -B "$p/frames.py"
python3 -B "$p/frames.py" --rebuild
python3 tools/run_tests.py --only test_dex_pair_frames_115.py
```
