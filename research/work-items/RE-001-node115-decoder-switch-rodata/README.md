# RE-001 #3929 · Switch tables for MessagePack and JSON readers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation lane, base 09fc348895. Which previously uncounted .rodata
inputs does the [family B harness](../RE-002-node115-serde-family-b/README.md)
produce at registered consumer addresses?

## Observations

The three locked builds reproduce 99,480 bytes in 243 disjoint input
sections from 125 distinct unlinked function hashes. Foundation accounts
for 37,840 bytes, including 34,840 vendored and 1,312 rust-core bytes.
The MessagePack build contributes 156 sections (91,456 bytes). The
first JSON build adds 48 (4,984 bytes) and the second adds 39 (3,040
bytes). These are incremental counts after excluding overlaps.

The 518 LEAs select 443 bases. Using one base per section misdirects
9,156 of the 24,870 cells. Of those, 7,450 miss valid instruction
starts in the consumer. Both decoders agree on all destinations when
using the subtable bases. At 0x405b0e0 the UserTokenState reader first
loads 0x7c05ac at +713, then 0x7c04ec at +773. The 384-byte object
consists of two equal-length tables.

The [records](records.json) list VAs (file offsets for .rodata), input
symbols, function hashes, owners and references as triples of instruction
offset, subtable offset and raw LEA bytes. [Linked bytes](linked.bin)
follow increasing VA order. Type names below follow the family B census.

* ReferenceOracleConfigChange at 0x1963dd0 loads 0x4e9518 at +135,
  0x4e989c at +197 and 0x4e98e4 at +456. The input spans 2,088 bytes.
  Its siblings at 0x333d850 and 0x4a27130 select 0x74167c and 0x873bd0.
  All 522 signed words differ between the first and either sibling by
  exactly the code VA shift minus the table VA shift.
* The same check holds for all 508 words of ActionDelayer at 0x5a9180,
  0x716ca8 and 0x8a2e0c, and all 59 words of GasAuctionChangeParams at
  0x5deaac, 0x7a58f8 and 0x92dfcc. The latter MessagePack reader at
  0x20affa0 first visits offsets 0, 204 and 60 in instruction order.
  The JSON reader at 0x20f4fe0 references 0x5e00a0 with the same offset
  order but uses different instructions. Order by data offset to find
  the base of each cell.

## Comparison and controls

The [replay](tables.py) filters registered code by exact FDE bounds,
target hash and a possible RIP-relative LEA whose first signed word
would reach that FDE. Require a complete symbol spanning a post-ThinLTO
section. The [placement check](../RE-001-node115-rust-switch-rodata/replay.py)
compares every code byte outside zero-filled four-byte relocation fields
of types 2, 4, 9, 41 and 42. Each PC32 reference to the input must decode
as a LEA and imply the same aligned VA. Require one local PC32 relocation
per zero word of the whole data section. Compute the signed value from
the consumer VA plus symbol offset and RELA addend minus the cell VA.
Only the layout comes from the target. Require every destination to be
an instruction start under Capstone and [GNU objdump](../RE-001-node115-rust-switch-rodata/objdump_check.py).

Use the first qualifying placement per consumer in build and sorted
object order. Exclude overlaps with all prior data and earlier selections.
Require raw equality, rejection after shifting four bytes either way,
and detection of each one-bit mutation at the first, middle and last
byte. See [offline output](offline.log).

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, binutils 2.42 and rustc
1.95.0 (59807616e, LLVM 22.1.2). From the root use a fresh output path.
The [build](build.sh) uses the existing locked vendored workspace, ThinLTO,
16 codegen units, overflow checks and v0 symbols. Only the target link
is skipped. Setting Cargo's target linker to true on this native host also
suppressed host build scripts, so the replay passes the flag to target
rustc through RUSTFLAGS. No captured or harness binary runs.

```sh
p=research/work-items/RE-001-node115-decoder-switch-rodata
out=work/decoder-switch
bash "$p/build.sh" "$out"
python3 -B "$p/tables.py" "$out" >"$out/replay"
cmp "$p/offline.log" "$out/replay"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make catalogue-check
```

Initial registration used --discover --register followed by make catalogue.
Default replay limits the search to the recorded consumers. Component and
dependency allocation follows each code window. This comparison establishes
the local table bytes only. Type names remain inferred. Other references,
callees, helper identities, original layout generation, unwind and whole
ELF identity remain unresolved. No gate change. Next compare the state
and pair decoders.
