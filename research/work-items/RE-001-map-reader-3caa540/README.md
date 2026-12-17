# RE-001 #3906 · Which pair layout fits the JSON reader at 0x3caa540?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `c162a4ab1ecaa092dd566348d236dfde4fc0c585`. This packet extends the
[RE-002 reader model](../RE-002-node115-elf-json-small-map/README.md) with
two array layouts. Its independently written SmallMap, lockfile, driver and
object reader are reused unchanged in work/. The reader is an independent control for
`node115-fp-small-map-json-w4-3caa540` with no new window credit. No gate change.

## Evidence

ELF VAs. Direct calls at 0x40c8a21 and 0x40c8b28 enter the complete
[0x3caa540, 0x3caac05) .text FDE. The cleanup following the tree drop
branch computes 5 times the capacity at 0x3caa890 and adds 8 times that
product to the original at 0x3caa894. It calls through 0x64df4a0 with
41 times capacity. The object path calls 0x372e810, whose 0x372e9bf
loads one byte followed by a 16-byte and a four-byte load from the value
reader's output. This suggests a 21-byte value and 20-byte key.
The arrays model size and drop only. Their JSON representations and the
original Rust types are unresolved.

The sequence path calls 0x37b4e20. The switch at 0x7b7ef0 has 33 signed
offsets checked against compiler relocations. Vtable 0x6465b20 has null
drop, size zero and alignment one. Its formatter matches the compiled
formatter including the literal `a map or a sequence of tuples`.
[census.json](census.json) retains every operand, GOT resolution, call
role, FDE, CFI and LSDA. Call destinations are observations at this site.
The two visitor bodies, tree drop 0x3933660, result cleanup 0x3cf9f70,
allocator, error helpers and unwind runtime are outside the claim.

## Implementation and comparison

Two independent ThinLTO builds give identical m_41 bodies and records.
One of one complete readers is relocation-qualified, zero raw-equal.
1,596 of 1,733 bytes agree raw. All 1,581 bytes outside the 38 four-byte
PC32, PLT32 and GOTPCREL fields agree. [bodies.bin](bodies.bin) contains
the original compiler section. The 88-byte LSDA and FDE instructions
agree. The FDE's CIE reference, initial PC and LSDA pointer are excluded.
CIE/personality identity and whole-image placement are open. The five
panic references agree on filename and column. Path prefixes differ. Only
read.rs differs in line (570 vs 597). Both de.rs lines match (1434 and 1445). The helper
names come from the model. Target FDE membership and GOT resolution
alone cannot establish helper identity.

[Offline results](offline.log) include a same-length 40-byte pair rejection,
one-byte extent changes, each unmasked byte flipped separately and a
low-bit change at each relocation. The upstream SmallMap tests exercise
duplicates, malformed inputs and the 64/65 boundary on synthetic fixtures.
No captured binary or model driver runs.

## Reproduce

From the repository root with Python 3.12.3, pyelftools 0.33, c++filt
and rustc 1.95.0 (59807616e). Use fresh output names. The build scripts
use the original release profile (opt-level 3, overflow checks, 16 CGUs)
and stop before linking.

```sh
p=research/work-items/RE-001-map-reader-3caa540
mkdir -p work
bash "$p/build.sh" f5one
bash "$p/build.sh" f5two
python3 -B "$p/census.py" work/f5one work/f5two
cargo +1.95.0 test --offline --locked -j4 --manifest-path work/f5one/model/Cargo.toml -p small_map --target-dir work/f5test
objdump -d --start-address=0x3caa540 --stop-address=0x3caac05 artifacts/node/115/hl-node
objdump -d --start-address=0x372e9a7 --stop-address=0x372ea46 artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use --write with census.py for regeneration. The follow-up
[sequence comparison](../RE-001-map-seq-37b4e20/README.md) tests
the 20/21 split against the tag byte in the sequence visitor.
