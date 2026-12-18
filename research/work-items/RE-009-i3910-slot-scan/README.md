# RE-009 #3910 · Slot prefix scan and terminal status

Storage, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 42d8fe8248 plus the [status comparison](../RE-009-i3910-iterator-status/README.md).
Static only. **No match or registration.** Three independently compiled
whole-function candidates isolate the remaining instruction differences
to vector growth and exceptional destruction.

## Evidence

ELF VAs. [LtHash removal](../RE-009-i3923-abci-lthash-erase/README.md)
calls 0x3d4a1f0 at 0x3c27d33. FDE 0x125b3c8 covers 0x3d4a1f0..0x3d4a639
exclusive. [comparison.json](comparison.json) retains all four bodies,
frames, call-site tables and the complete per-variant operand records.
See the [scan disassembly and row controls](../RE-001-i11358-w13n5-storage-prefix-scan/README.md)
for instruction coordinates and malformed-key behavior.

In [main.rs](main.rs), the table holds a prefix and an Arc to an inline
DB. The handle is loaded via +24 then +64. The concatenated seek key
feeds strip_prefix only as a membership test. Extraction uses the original
prefix length, preserving the extra query bytes as part of the 52-byte
key. Malformed suffix lengths advance the iterator. Missing keys or prefix
mismatches stop the scan. Value absence skips a row. The call at 0x3d4a436
takes a byte slice and returns a 40-byte result retained in the row.
The decoder follows the [MessagePack probe](../RE-015-node115-evm-db-table-helpers/README.md).
Only the call boundary is compared here.

The 96-byte row in [rows.rs](rows.rs) pairs a 56-byte key with the
decode result. [rowerror.rs](rowerror.rs) adapts the [prior cleanup
model](../RE-009-i3910-slot-release/README.md). The wrapper delegates
destruction exactly once. These names, error variants and types model
observed layout and drops. Original declarations remain unknown. In the
normal return, the saved vector survives either status from 0x46f4390
at 0x3d4a4dc. The compiler puts status first in memory even though the
source moves rows into Scan before asking for status.

## Implementation and comparison

All variants use a separate row library. The experiment changes the
append inline hint and concrete versus generic out-of-line error drop.

| Build | Append hint | Drop | Complete bytes | Growth at 0x3d4a4b0 | Error at 0x3d4a5b6 |
| --- | --- | --- | ---: | --- | --- |
| Target | unknown | unknown | 1097 | GOT 0x64e9690 to 0x43bbdb0 | direct 0x3d57b50 |
| split | none | concrete | 1098 | GOT | GOT |
| local | inline | generic | 1096 | direct | direct |
| both | inline | concrete | 1097 | direct | GOT |

The last variant agrees in 779/1097 unplaced bytes. The opposite size
changes cancel. Neither unequal extent was truncated or padded. The
comparison decodes 227 instructions in order on each side. It checks
all 20 internal branches by mnemonic, width and destination instruction
index. For 30 object RELA sites it checks the zero four-byte operand,
type, addend -4, symbol role and corresponding target destination.
The two call encodings are E8 rel32 and FF 15 disp32. All other instruction
bytes agree under that diagnostic comparison. A differing call opcode
is a mismatch, even when it refers to the expected operation. No combined
candidate, byte mask or credit is derived from these variants.

The CIE agrees outside the personality field. Only split reproduces
the FDE instruction bytes after the augmentation. All three 72-byte
exception tables differ at 0x305068. A one-byte shift, truncation, first
opcode change and nonzero first relocation input each fail the checks
on every candidate.

## Reproduce

Run at repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
LLVM 22.1.2, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, GNU nm,
libclang and the offline Cargo cache. [build.sh](build.sh) copies the
[table delete](../RE-009-node115-db-table-delete/README.md) locked
manifest and bindings patch. The status probe first builds dependencies.
The row library uses 16 codegen units, the scanner eight with release
ThinLTO. Both use opt-level 3 and overflow checks. Native FFI symbols may
remain unresolved. Binding names and unused fields warn. No probe or
capture is executed.

```sh
p=research/work-items/RE-009-i3910-slot-scan
for i in c d; do
    bash "$p/build.sh" work/near18$i >work/near18$i.log 2>&1
    python3 -B "$p/compare.py" work/near18$i >work/scan18$i.log
    cmp "$p/offline.log" work/scan18$i.log
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The first replay with `--write` generated the comparison. Both builds
agree on its contents. The initial exploratory build collected stale
objects from preceding variants, so the final script moves the scan
object out of the dependency directory after each compilation.

## Limits

This is a bounded source hypothesis. Helper internals, the Location
contents, original module boundaries, error vtables, data layout outside
the accesses, successful native linking and storage identity remain open.
Next test whether upstream sharing of the grow_one specialization permits
a local error drop and the observed indirect growth call together.
