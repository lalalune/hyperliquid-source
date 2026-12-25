# RE-008 #3926 · Can the weighted caller emit both validator locations?

Consensus, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7e76d6bd8c739846dc776dbc9000cf5727ac6080. MIT static Rust experiment.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e), GNU binutils 2.42,
Python 3.12.3, pyelftools 0.33, Capstone 5.0.7. From the project root
run only offline builds and reconstructed tests.

```sh
d=research/work-items/RE-008-node115-i3926-pair-a
p=$d/quorum-validator-locations
w=$(bash "$d/quorum-drain-archive/build.sh")
for i in weight-join fold-join selection-callees validator-locations; do
    bash "$d/quorum-$i/build.sh" "$w" >"$w/$i.log" || exit 1
done
python3 -B "$p/check.py" "$w" >"$w/result"
grep -v '^$' "$w/validator-locations.log" | cmp "$p/tests.log" -
diff -I '^lib.*[.]rlib ' "$p/trace.log" "$w/result"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Both fresh archives and all objects must reproduce between builds.
Historical archive hash drift is described in ../quorum-total-frame.
Retain object checks across replays. No masks on data or code.

## Evidence and implementation

Earlier quorum-weight-join placed both PC32 references from target
observations. quorum-selection-callees emitted seven-byte filenames.
Use the path and coordinates observed there as inputs to a Rust source
layout experiment. The local total helper permits line 26 to execute
after line 30. A closure version produced a 370-byte predicate and
moved the second field to +315. The local function restores +310.

Follow the predicate's section relocations at +110 and +310 through
their actual Location objects. Each compiler R_X86_64_64 points to
.rodata.str1.1+184. Compare the 38-byte slice with 0x44ae86 once.
Both records have a zero on-disk pointer, length 38 and two u32
coordinates. Check both source tokens. Construct the expected ELF
RELA triples from record VA, RELATIVE type and placed path VA and
compare them with the unique dynamic entries. ELF VAs below.

| RSI LEA | Location | line, column | RELA |
|---|---|---|---|
| 0x4d3e20b | 0x649cd70 | 30, 15 | 0xd0f50 |
| 0x4d3e2d3 | 0x649cd58 | 26, 15 | 0xd0f38 |

## Results and limitations

Both old records fail. Both new records match raw, both swaps fail,
and all 134 distinct data bytes reject low-bit flips. This includes
48 reconstructed dynamic relocation bytes. No linker invocation is
claimed. trace.log preserves raw and placed code for four complete
readelf ranges at 0x4d3e1a0, 0x4e44c00, 0x5138730 and 0x57f54e0.
All 1,873 bytes still match after S+A-P placement and reject individual
flips. Both Rust tests passed across 13 cases and eight layouts.

The known coordinates constrain this model. Original code structure,
loader state and integrated identity remain unresolved. No additional
registration or gate requested. Next determine how to retain the 515
byte selected body while inlining the map step in the total reduction
(369 versus 669 bytes here).
