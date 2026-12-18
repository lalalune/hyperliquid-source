# RE-009 #3910 · Slot prefix scanner at 0x3d4a1f0

Storage, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference b6747aa7f3 with the preceding [slot scan](../RE-009-i3910-slot-scan/README.md)
and [iterator status](../RE-009-i3910-iterator-status/README.md) packets.
Static comparison of one full first-party function. No gate change.

## Evidence

All addresses are ELF VAs. The LtHash removal call at 0x3c27d33 targets
0x3d4a1f0. FDE 0x125b3c8 and the compiler STT_FUNC each give 1,097 bytes,
ending at 0x3d4a639 exclusive in the target. The 227 instructions include
20 internal branches. The concatenated seek prefix is tested before removing
the table prefix alone. A 52-byte suffix supplies a 20-byte address and a
big-endian slot. A different suffix length skips the row. A missing key
or prefix mismatch terminates the loop. The 96-byte row retains the result
from 0x3d48180. The call at 0x3d4a4dc retrieves terminal status separately.
See the [key controls](../RE-001-i11358-w13n5-storage-prefix-scan/README.md)
and the [error destructor](../RE-009-i3910-slot-release/README.md).

## Implementation and comparison

The initial scanner uses the unchanged prior [main.rs](../RE-009-i3910-slot-scan/main.rs).
The previous split build emitted an indirect call at 0x3d4a5b6 and measured
1,098 bytes. Keeping the row append in the rlib, removing the forced inline
hint on Holder::drop and limiting the out-of-line release function to the
parent module gives both observed call forms in one compilation.

| Site | Object field | Linked destination |
| --- | --- | --- |
| 0x3d4a4b0 | +0x2c2 GOTPCREL | 0x64e9690 → 0x43bbdb0 vector growth |
| 0x3d4a5b6 | +0x3c7 PLT32 | 0x3d57b50 error release |

Two fresh builds give 990/1,097 raw bytes equal and 977/977 outside
30 disjoint four-byte ELF RELA fields, each with addend -4. [bodies.bin](bodies.bin)
holds unplaced compiler bytes. [census.json](census.json) records all
differences and destinations. The comparator checks instruction roles,
repeat bindings, 20 registered peer hashes, the bcmp import and unwind
PLT. The diagnostic at 0x64938a8 and the object ABS64 record agree on
src/db_iterator.rs line 109 column 51. The path prefixes and lengths differ.
The CIE personality resolves through 0x64efa28 to 0x5cad7b0. The FDE
instructions and 72 LSDA bytes at 0x305068 agree. After binding the
operands, flipping a bit at each byte fails, as do entry shift, truncation
and a one-byte LSDA shift. Destination checks use the observed linked
operands. This is relocation-qualified evidence.

The second build configuration uses [main.rs](main.rs). Separating the
depth-32 MessagePack read, as in the [EVM decoder probe](../RE-015-node115-evm-db-table-helpers/README.md),
and retaining the std::io::Error drop symbol gives the same scanner
bytes and a matching 0x3d48180 in that very object. The scanner's
+0x247 PLT32 references the local decoder section. The 417-byte
decoder has 362 raw bytes equal, 357/357 outside 15 RELA fields,
matching FDE instructions and a matching 44-byte LSDA at 0x304e4c.
Its separate EVM registration is unchanged. No decoder helper or
deserialize implementation is inferred from that match.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, GNU nm 2.42,
libclang, rustc 1.95.0 (59807616e) and LLVM 22.1.2. From repository root
with the offline locked crates cached, run the following commands.
[build.sh](build.sh) reuses the table-delete lockfile and binding patch,
opt-level 3, overflow checks and ThinLTO in the scanner. The row rlib
uses 16 codegen units and the scanner uses eight. Native FFI symbols
can remain unresolved. No probe or captured binary runs.

```sh
p=research/work-items/RE-009-i3910-slot-scan-match
for i in a b; do
    bash "$p/build.sh" work/replay19$i >work/build19$i.log 2>&1
    python3 -B "$p/census.py" work/replay19$i >work/check19$i.log
    cmp "$p/offline.log" work/check19$i.log
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The first pass used `--write`. Registration uses
`python3 -B "$p/census.py" work/replay19a --register` and `make catalogue`.

## Limits

In the first configuration five same-build helpers match outside RELA, with no additional registration.
These are concat 0x44e5db0, status 0x46f4390, error release 0x3d57b50
(four extra CFI padding bytes), raw iterator drop 0x3d55df0 and options
drop 0x46eccb0. In that build the decoder measures 429 vs 417 bytes, growth 38 vs 100
and vector drop 241 vs 94. The growth probe calls grow_amortized while
the target passes alignment 8 and stride 96 to 0x43bd550. The target vector
drop delegates at 0x3d55e67 to 0x3da4c20. The helper bodies in the JSON
retain these negative results. The source types and visibility are
hypotheses. Original crate boundaries, full helper placement, dynamic
error tables, native linking and storage identity remain open. Next test whether isolating
the vector destructor reproduces the call to 0x3da4c20.
