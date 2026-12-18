# RE-001 #3929 · Rust dispatch tables from compiled consumers

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation lane. Base for discovery `b27db0c71e9ce7aa2e50279d6622ca97916b9fd7`.
Which additional .rodata switch sections can be placed by matching the
compiled functions themselves, including tables outside the earlier
[equal-range list](../RE-002-node115-data-objects/README.md)?

## Observations

All 700,664 bytes in 3,849 disjoint sections agree without masks.
There are 3,255 sections shorter than 128 bytes. Of the section
starts, 57 (22,240 bytes) are absent from the prior list.
The 3,849 consumers share 1,266 unlinked body hashes.
Their 5,564 LEAs resolve to 5,242 distinct bases across 175,166 cells.
Using the section start throughout the 747 multi-base sections
changes 50,852 destinations. Of these, 39,407 would fail the
independent instruction-boundary check.

| Build | Sections | Bytes |
| --- | ---: | ---: |
| 0 RE-010-alt-action-deserializers | 2,258 | 208,760 |
| 2 RE-011-alt-evm-decoders | 401 | 13,136 |
| 3 RE-008-alt-exchange-book-records | 243 | 11,156 |
| 4 RE-008-alt-oracle-hip3-template | 306 | 218,236 |
| 5 RE-008-alt-spot-evm-outcome | 90 | 66,916 |
| 25 RE-002-node115-elf-rmp-message-readers | 81 | 79,552 |
| 24 RE-002-node115-elf-rmp-action-readers | 34 | 42,360 |
| 23 RE-002-node115-elf-json-small-map | 128 | 16,896 |
| 22 RE-007-node115-dex-registry-identity-batch-9 | 41 | 20,448 |
| 1 RE-010-alt-action-serializers | 181 | 12,140 |
| 8 RE-010-alt-trading-state-json-decoders | 86 | 11,064 |

- At 0x149eb74, `488d0dd9d6fbfe` loads 0x45c254. Its 16-byte
  section ends at 0x45c264, the beginning of a separately registered
  table. The first cell `30290401` selects 0x149eb84.
- At 0x17bf38e, `4c8d052bdfcdfe` points at 0x49d2c0. The next
  instruction sign-extends the indexed displacement. The first cell
  `de203201` selects 0x17bf39e. Searching only the action build
  (index 0 from the earlier list) missed this 72-byte object. The
  exchange book build (3) supplies a matching deserialize_newtype_struct.
- The any_inner at 0x1a8dd20 uses a 1,892-byte section absent from
  that list. At 0x1a8ddbe and 0x1a8de0c, RIP-relative LEAs give
  0x5440dc and 0x544460. The first words `f39c5401` and `bc995401`
  of these subtables select 0x1a8ddcf and 0x1a8de1c respectively.
- The same unlinked any_inner body matches consumers 0x19deef0,
  0x31ad940 and 0x494a520. Their tables at 0x50bc80, 0x6cba40
  and 0x8380c0 have the same length. Reusing the first placement
  for either sibling fails at every byte of all 472 cells.
- At 0x1bc4147 and 0x1bc4185, two of the LEAs in 0x1bc40c0
  give 0x5a04e0 and 0x5a0864 in a 2,144-byte section. The first
  cells `783c6201` and `32396201` select 0x1bc4158 and 0x1bc4196.

## Method and boundaries

[Discovery](dispatch.py) starts with registered #115 FDE extents,
excluding native-libraries, extent mismatches and the consumers already
covered by the [first switch comparison](../RE-001-node115-rust-switch-rodata/README.md).
The consumer must contain an 8d byte. Group by length and initial byte,
then pair a whole symbol spanning an object code section with the
digest-checked FDE. Require every code byte outside four-byte relocation
fields (2, 4, 9, 41 or 42) to agree. Take the first qualifying section
per consumer, in build order and sorted object order. No prior object
VA, cell value or source index is required for discovery.

Use the earlier packet's place function. Every local PC32 LEA to that
section must imply the same start. Every four-byte slot must be zero
in the relocatable object with one PC32 relocation naming the code
section. Compute each word as consumer VA plus symbol offset plus RELA
addend minus cell VA. Add the signed result to the active subtable
base (last referenced base at or before the cell). Check each destination
against the decoded instructions of the FDE. Compare with the complete
target data without masks. Require disjoint windows, a mismatch after
shifting one cell either way and exact detection of single-bit errors
at the first, middle and last bytes. The [independent GNU objdump
check](objdump.log) validates all xrefs and destinations.

Addresses are VAs, equal to file offsets for .rodata here.
[Records](records.json) contain input symbols and hashes, allocations,
extents and triples of instruction offset, subtable offset and raw bytes.
[Linked data](linked.bin) is concatenated in increasing VA order.
The data registry uses the existing code component and dependency tags.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, GNU binutils 2.42, rustc
and cargo 1.95.0. Use the repository root and a fresh output directory.
The [build](build.sh) retains intermediate objects from the original
locked release harnesses, with no source changes. The spot harness alone
failed to link on six unresolved _rjem_* symbols. Its binary crate
was rebuilt with the archive from build 4 as a linker input. Only
the intermediate Rust objects are used for comparisons.
The message reader harness failed to link on sdallocx. Its retained
build recipe uses -Clinker=true. The ELF reader harnesses here use
the same object-only approach. Their output is not a linked program.
Two builds of every harness reproduced the same records and linked
data. Run the commands below again with another fresh output directory
to repeat that check.
Registration used --discover --register and make catalogue. Normal
replay restricts the search to recorded consumers so new code windows
do not expand the population. No captured executable or probe is run.

```sh
p=research/work-items/RE-001-node115-rust-dispatch-rodata
out=work/dispatch-build
bash "$p/build.sh" "$out"
python3 -B "$p/dispatch.py" "$out" > "$out/replay.log"
cmp "$p/offline.log" "$out/replay.log"
python3 -B - "$p" <<'PY' > "$out/objdump.log"
from pathlib import Path
import sys
p = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(p.with_name("RE-001-node115-rust-switch-rodata")))
import objdump_check
objdump_check.HERE = p
objdump_check.main()
PY
cmp "$p/objdump.log" "$out/objdump.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make catalogue-check
```

## Limits

These are data comparisons at observed addresses. Type names in stand-in
harnesses remain provisional. Other data, callees, helpers, historical
layout and unwind behavior remain open. The previous evidence for
0x947e6c does not qualify here. The std panic hook in build 0 has a
relocation outside the accepted set and two different code bytes at
offsets 53 and 54. No gate changes or new function claims. Next trace
that TLS access and compare the remaining vendor switches.

Git classified linked.bin as text and flagged two bytes inside signed
displacements as trailing spaces. The local .gitattributes marks this
file binary to preserve the exact compiled data.
