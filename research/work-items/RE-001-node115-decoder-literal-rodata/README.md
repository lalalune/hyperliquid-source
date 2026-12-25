# RE-001 #3929 · Decoder fields, diagnostics and HTTP tables

Foundation lane. Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Discovery base 09fc348895. Which complete read-only input sections
without relocations can the [decoder builds](../RE-001-node115-decoder-switch-rodata/README.md)
and [vendor builds](../RE-001-node115-rust-vendor-switch-rodata/README.md)
also reproduce?

## Observations

There are 974 disjoint raw-equal .rodata inputs (31,874 bytes) at
972 RIP-relative LEAs and two MOVUPS loads from 562 registered
consumers. Foundation accounts for 25,791 bytes, including 21,260
vendored bytes, 2,546 rust-std bytes and 1,342 rust-core bytes. The
[records](records.json) contain input names, original VAs (equal
to file offsets for .rodata), instruction bytes, symbol offsets,
addends, unlinked function hashes and allocations. [Compiled
payloads](compiled.bin) are concatenated by increasing VA.

For 124 of these inputs the replay also checks a matching dispatch
table consumer. All 47 shared consumers have identical unlinked code
hashes and lengths across the two comparisons.

The field `override_max_signed_distances_from_oracle` occupies 41
bytes per copy. The three consumers have the same unlinked code hash
beginning cd6088e3c. The [switch packet](../RE-001-node115-decoder-switch-rodata/records.json)
also records their separate dispatch tables.

| Consumer VA | LEA VA | Raw instruction | Literal VA | Switch VA |
| --- | --- | --- | --- | --- |
| 0x2746cf0 | 0x2746f0f | 488d0d8afbeafd | 0x5f6aa0 | 0x5f5284 |
| 0x445e110 | 0x445e32f | 488d0d493737fc | 0x7d1a7f | 0x7ce94c |
| 0x5ae9d60 | 0x5ae9f7f | 488d0de848e5fa | 0x93e86e | 0x93d070 |

The serde_json diagnostic formatter at 0x5c54e90 selects the 62-byte
control-character message at 0x9460e2 via `488d351512cffa` at 0x5c54ec6.
At 0x5c550dd, `488d358410cffa` selects the 44-byte nonfinite float
key diagnostic at 0x946168.

## Other observations

After excluding prior windows the nine decoder builds supply 263
sections (4,602 bytes). Build b21 adds 91 sections (2,691 bytes),
including the 54-byte PerpsAtOpenInterestCap variant diagnostic
at 0x640d2c from the LEA at 0x277353b. Build b20 adds the 10-byte
signatures field at 0x5e5f06. Build b18 adds 57 sections (697 bytes),
including the 46-byte LazyLock diagnostic at 0x949c9e.

Build b10 adds 562 sections (23,874 bytes). Header::value_slice at
0x17982e0 loads 0x486995 at +120. Its 2,700 bytes are exactly the
concatenated decimal encodings of 100 through 999. Comparing the
compiled table with that sequence checks both ends and all 898
interior entries. The LEAs at 0x17a83f4 and 0x2e768f7 select identical
648-byte length arrays at 0x49b438 and 0x620800. Each has 81 u64
entries beginning 6, 14. See the [earlier header analysis](../RE-002-i3929-elf-header-tables/README.md)
for additional copies. No name pointer arrays are included.

In HttpDate::fmt the MOVUPS at 0x2e58791 has bytes
`0f10050d207cfd`. The PC32 addend is +9. The effective address
0x61a7a5 points 13 bytes into the 29-byte object at 0x61a798.
The comparison covers the whole input, including the prefix before
the load. The other MOVUPS at 0x5ca1d91 uses addend -4 and reads
from the beginning of a 20-byte object at 0x949fc7.

## Replay and controls

Use Linux x86-64, Python 3.12.3, Capstone 5.0.7 and Rust 1.95.0
(59807616e). From the repository root use fresh output or reuse
the exact builds of both switch packets. The vendor script fetches
locked dependencies and compiles offline. Its b19 and b26 outputs
are unused here. No captured or harness binary runs.

```sh
p=research/work-items/RE-001-node115-decoder-switch-rodata
q=research/work-items/RE-001-node115-decoder-literal-rodata
out=work/decoder-literals
bash "$p/build.sh" "$out"
bash research/work-items/RE-001-node115-rust-vendor-switch-rodata/build.sh "$out"
python3 -B "$q/literals.py" "$out" >"$out/literal.log"
cmp "$q/offline.log" "$out/literal.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
make catalogue-check
```

[Replay](literals.py) uses the earlier [input and code checks](../RE-001-node115-rust-literal-rodata/replay.py).
Require whole function symbols spanning their code sections, registered
FDE extents and target body hashes. All code outside zero four-byte
RELA fields of types 2, 4, 9, 41 or 42 must agree. For PC32, subtract
symbol offset and addend from field VA plus signed displacement, then
validate the effective address against the decoded RIP operand. Require
aligned, unmerged, ALLOC-only PROGBITS sections of at least eight bytes
without relocations. Check both bounds and every byte. Use the first
qualifying reference per address and reject any overlap. Fewer distinct
payload hashes (630) than placements reflect reuse.

Both one-byte shifts must disagree. One-bit changes at the first,
middle and last bytes must yield exactly the changed offset. The
oracle triplet must have distinct instruction bytes and identical
compiled content. See [offline output](offline.log). Initial registration
used --discover --register and make catalogue.

The component and dependency follow the observed consumer. This
establishes a reference and full payload, with no new code, exclusive
ownership, helper, unwind, whole-ELF or gate claim. Next examine
uncompared merged strings referenced by the same readers.

Owner update 2026-12-23: 1 data window whose only consumer is an EvmContract decoder moved with that consumer from evm to assets (evm ownership pass 6, RE-001 moved-windows.tsv). records.json component fields and the fp-evm / fp-assets shards were updated; bytes are unchanged.
