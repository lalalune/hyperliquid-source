# RE-001 #3929 · DecimalSeq left-shift thresholds

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation, rust-core. Can the lookup objects in the stock compiler
archive be verified despite its different function extent? Base
`b27db0c71e9ce7aa2e50279d6622ca97916b9fd7`.

## Evidence

The [release-source study](../RE-002-node115-decimal-shifts-source/README.md)
already reports both hashes. This comparison independently reproduces
all 1,438 bytes from integer powers, checks the two complete libcore
input sections and registers only the data. See [field and object
records](records.json), [compiled bytes](compiled.bin) and [raw output](offline.log).
VAs equal file offsets in this .rodata section.

The registered helper spans 0x167e4a0..0x167e6d3 exclusive. The
[ThinLTO census](../RE-002-node115-thinlto-std-vendor-census/README.md)
record 119 supplies the unlinked 563-byte body and eight relocation
fields. All 531 bytes outside them match. The shipped rustc 1.95.0
libcore archive has a 560-byte body with the same symbol. Its first
difference against that unlinked code is at +136. Both PC32 references
lie inside the common prefix, at +34 and +94 with addend -4 and
symbol offset zero. The LEAs at 0x167e4bf (`488d156c0edffe`) and
0x167e4fb (`488d1db20edffe`) resolve to 0x46f332 and 0x46f3b4.
Both complete relocation-free objects match without masks. No credit
is taken for the shorter body.

At 0x167e4ba the code masks the shift count to six bits. It reads
two consecutive u16 entries, splits off the high five bits at
0x167e4ce and masks both offsets with 0x7ff. At 0x167e4ea it loads
0x51c (1,308). The loop compares digits at 0x167e52c and 0x167e532.

- For each k from 1 through 60, the high bits are the decimal digit
  count of 2^k. The low bits index the start of 5^k in the second
  section. Those powers are concatenated in decimal, one numeric
  digit per byte, most significant first.
- Word zero is zero. Words 61 through 64 are 1,308. The 65 words
  bound all 64 slices, including the empty slices at zero and 61
  through 63. The final digit is at 0x46f8cf, immediately before
  the independently compared normalized power table.
- One-byte shifts in both directions and bit flips at the first,
  middle and final bytes fail for each input.

## Reproduce

From the root with Linux x86-64 rustc 1.95.0 (59807616e), Python
3.12.3, Capstone 5.0.7 and GNU binutils 2.42. The replay checks
the archive hash and the registered FDE. Registration used --register
and make catalogue. Rust [license](../RE-001-node115-core-unicode-rodata/MIT.txt).

```sh
p=research/work-items/RE-001-node115-decimal-shift-rodata
python3 -B "$p/replay.py" >work/decimal-shift.log
cmp "$p/offline.log" work/decimal-shift.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -dw --start-address=0x167e4a0 --stop-address=0x167e540 artifacts/node/115/hl-node
make catalogue-check
```

This is static data evidence using a distributed archive and retained
ThinLTO objects. No compiler rebuild, captured execution, full algorithm
claim, panic location coverage or gate change. The remaining question
is which compiler changes explain the three-byte body length difference.
