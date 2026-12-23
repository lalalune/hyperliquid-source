# RE-002 #11363 Weekday calculation through both slice arrays

Foundation dependency, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 319555754e7be6d2dd41602465bbf3c2ddd06d67. Static only.

## Evidence

Change types: non-ui
Test results: Python 3.12.3 in C time locale, rustc 1.95.0 (59807616e), rust-lld 22.1.2, GNU readelf 2.42. Both builds agree on the object and extracted sections. All 8,192 low-bit patterns passed for each of 12 tables.
Proof of change: Month packets left both weekday tables unresolved. Propose 38 windows in records.json with offsets into decoded linked.hex. No overlap with the 33,149 base catalogue records. Raw equality covers 346 .rodata, 1,344 .data.rel.ro and 2,016 .rela.dyn bytes without masks.
Runtime logs: records.json records target traces in ELF VAs, object relocations, placements, hashes and wrong-link bytes. linked.hex preserves the independent build output with shared names included once.

## Reproduce

From repository root replay the sibling chrono-long-months packet and its prerequisites first. Its build and comparison routines supply ELF section mapping, FDE checks and two rustc --crate-type=lib --emit=obj -O builds with rust-lld -flavor gnu -shared -Bsymbolic and the listed section starts. No Cargo dependencies.

```sh
make fde-index
p=research/work-items/RE-002-node115-data-objects/chrono-weekdays
python3 "$p/replay.py" > work/weekdays.json
cmp work/weekdays.json "$p/records.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

The first trace starts at 0x150e2a7. EDX receives the sum of bits 4 through 12 and bits 0 through 2 of EBP. Multiplying by 0x2493 and shifting right 16 gives the quotient by seven across sums 0 through 518. Subtracting seven times that quotient yields 0 through 6. The incremented remainder is replaced with zero for remainder six. The program scales this Sunday-first index by 16. The arithmetic model checks the observed instructions against Python's Monday-first calendar using both target arrays. This covers bit 3 both ways and includes patterns without a valid date interpretation.

LEAs at 0x150e30d and 0x150e31f select 0x63fc5f0 and 0x63fc3a0. Indexed addresses go to RSP+0x1e8 and RSP+0x1b0. The load at 0x150eeb2 reads the full pointer and length. Loads at 0x150ec39 and 0x150f15f read the short pointer and compare remaining capacity against two. Traces include the same instructions in all six formatter FDEs.

Using the earlier short month string base, the model places abbreviations 21 bytes before it and five full names 105 bytes after it. Thursday and Saturday use two shared placements observed in the first group. The Rust constants generate both descriptor arrays together. The 14 linked RELATIVE records per group split into two runs in the target, located by the descriptor slot addresses.

## Results and limitations

All first and last byte flips failed comparison. Moving only the abbreviation pool to the next copy preserved both descriptor tables and all strings but changed exactly the first seven relocations. The placement model remains conditional on observed anchors. No full caller CFG, calendar input validity, helper, vtable, whole-link or gate claim. Next check the formatter's numeric weekday output against the same remainder.
