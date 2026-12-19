# RE-001 #3929 · SpotClearinghouse MessagePack tables

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 1edee8fdb6. The [dispatcher comparison](../RE-007-risk-spot-clearinghouse-dispatch/)
checked two code variants and their field tables. This checks complete
compiled data inputs including the third placement, at 0x827620.

## Observations

| Variant | Consumer VA | Code size | Data VA | End exclusive |
| --- | --- | ---: | --- | --- |
| a | 0x197a6c0 | 17315 | 0x4f0734 | 0x4f0ec0 |
| c | 0x31b5450 | 17384 | 0x6cdfb8 | 0x6ce744 |
| a | 0x4915f50 | 17315 | 0x827620 | 0x827dac |

All LEAs at code offsets 186, 248, 2324 and 2384 reference bases
0, 900, 972 and 1872 bytes into the same input respectively. Data VAs
are file offsets. The 1,932 bytes include two 225-entry tables, an
18-entry table and a final 15-entry field table. Each layout reaches
57 distinct local destinations. All 483 local destinations agree
between the two placements of a. Comparing a to c after placement
removal gives 191/225, 0/18, 202/225 and 12/15 differences in data
order. An identical 18-entry subtable cannot establish full identity.

[Replay](exchange.py) checks the complete compiler code hash at each
registered consumer, the code and FDE extents, and the four encoded LEAs.
Both variants have the same mangled reader name in one build. The suffix
is path-sensitive. After checking the full name pattern and each exact
input hash, only the report label omits the legacy hash. Distinct code
hashes select the variants. The [decoder comparator](../RE-001-node115-decoder-switch-rodata/tables.py)
allows four-byte code relocation fields of kinds 2, 4, 9, 41 and 42.
Each data cell is a zero word with a local PC32 relocation. Consumer VA
plus local symbol offset plus addend minus word VA gives all 1,449
words without data masks. Capstone and GNU objdump verify each target.

All 483 words from the first placement of a fail at the other placement.
Using the first base throughout misdirects 774 words. Shifting each
section four bytes either way and corrupting one bit at the first, middle
and last bytes fail comparison. [Records](records.json) retain all
references and digests. [Linked bytes](linked.bin) are in VA order.
These 5,796 bytes follow the vendored risk dependency ownership. This
establishes no additional code, independent layout, type uniqueness,
callee, vtable, unwind or gate credit.

## Reproduce

Repository root, Linux x86-64, rustc 1.95.0 (59807616e, LLVM 22.1.2),
Python 3.12.3, Capstone 5.0.7, GNU binutils 2.42, locked offline inputs.
[Build](build.sh) runs the existing comparison including its two builds
per variant, then checks the previous log byte for byte. The initial
object glob missed single-suffix probe objects. Symlinks expose those
unmodified objects with the double suffix used by the decoder comparator.
Initial registration used `--discover --register` and `make catalogue`.

```sh
p=research/work-items/RE-001-node115-exchange-map-rodata
for out in work/spot-a work/spot-b; do
    bash "$p/build.sh" "$out"
    python3 -B "$p/exchange.py" "$out" >"$out/replay.log"
    cmp "$p/offline.log" "$out/replay.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

[Raw checks](offline.log) use only static analysis.
