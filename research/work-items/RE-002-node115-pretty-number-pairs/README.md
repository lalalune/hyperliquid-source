# RE-002 #11389 · Three pretty JSON number pairs at 0x22f7460, 0x22f7ed0 and 0x22f8440

Foundation, dependency `vendored-crates`. Reference and source base
`e558ef9e57044b574eaedf34351c5647cdc0fb97`. Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses with exclusive ends.

## Result

The [side-array study](../RE-001-node115-json-side-arrays/) left
the 749-byte numeric writer open. Does the timing of the element loads
explain the mismatch? In [main.rs](main.rs), a two-element array of
`Cell<u64>` keeps both reads after indentation in this build. Its
serde_core 1.0.229 Serialize implementation over serde_json 1.0.154
PrettyFormatter matches three complete functions. This establishes a
possible source and does not identify the original wrappers or their
mutability.

| Array FDE | Both decimal calls | Digit pairs | Decimal location |
| --- | --- | --- | --- |
| 0x22f7460..0x22f774d | 0x2caca90 | 0x60ec25 | 0x644dd98 |
| 0x22f7ed0..0x22f81bd | 0x2e06970 | 0x616eed | 0x6451aa0 |
| 0x22f8440..0x22f872d | 0x25fba40 | 0x5f1383 | 0x6433598 |

Each array has 695/749 equal raw bytes and 685/685 equal bytes outside
16 ELF RELA fields. Total coverage is 2,247 bytes over three FDEs.
Only the array windows receive credit.

## Independent callee checks

The two PLT32 fields at +216 and +422 reference the same object symbol.
Within each target FDE the two destinations must agree. Each target's
322-byte FDE independently matches the complete itoa 1.0.11 u64 writer
from that same object, including all 294 bytes outside seven RELA
fields. Its three PC32 references point to the indicated 200-byte
decimal table. Two more PC32 references select lib.rs at 224, column 1.
The remaining GOT loads select the subtraction and addition overflow
handlers. All six unwind comparisons agree. Substituting either other
decimal address fails for every array.

Seven reserve calls target 0x231e050. Four memcpy operands use the
GLOB_DAT slot 0x64df508. The array finalizer is 0x2331920. The two
remaining fields select ser.rs at 1979, column 9 and the addition
overflow handler. File prefixes and vendor directory spellings differ.
[records.json](records.json) lists all operands. The comparison is
unlinked. There is no global address assignment or linked credit.
[bodies.bin](bodies.bin) stores the unmodified object array once
at offset 0 and the supporting decimal body once at offset 749.

## Reproduction

Run from the repository root with Python 3 and Rust 1.95.0 with
x86_64-unknown-linux-gnu installed. Each temporary build uses a fresh
offline Cargo home, local dependencies and the supplied lockfile.
Cargo builds the libraries with a no-op linker. Rustc emits the probe
object with checked overflow, one codegen unit, optimization level 3,
`-Clto=fat --emit=obj`. No application or node is executed.
The first capture used `--write`.

```sh
p=research/work-items/RE-002-node115-pretty-number-pairs
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest discover -s tests -p test_pretty_number_pairs_115.py
```

[offline.log](offline.log) records two clean builds, plain u64 and
narrower cell controls, code mutations and incorrect callee assignments.
No gate change is requested.
