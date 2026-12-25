# RE-009 / #3910 — Three ABCI visitors for Storage snapshot roots

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `a0f078a4c5e002326e0258e0bcdb8ca86e56c232` with concurrent
registry work. [previous.json](previous.json) freezes the three inputs.
Static comparisons only. No captured executable or compiled probe ran.

## Result

The three complete Rust visitors reproduce 512 of 512 code bytes.
The [ABCI wave 3](../RE-009-i3923-abci-relocations-wave3/comparison.json)
input already placed the display, unwind and panic references of each
visitor. The five unplaced references per visitor covered 60 bytes.
Sixteen of those bytes already agreed. Predicting all eight references
per body, including both cleanup calls, raises raw agreement by 44 bytes.
The final comparison has no masks.

| Start | Root slots | Rust input | ET_REL | ABCI original | Storage probe | ABCI wave 3 | Placed | FDE | LSDA |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- | --- |
| 0x1419900 | 12, 25 | f64 | 144 | 146 | 145 | 158 | 172/172 | 0x103d6c4 | 0x16c31c |
| 0x14199b0 | 17, 24, 55 | u64 | 141 | 142 | 142 | 154 | 169/169 | 0x103d6ec | 0x16c340 |
| 0x1419d40 | 23, 38, 46, 50 | u8 | 143 | 144 | 144 | 156 | 171/171 | 0x103d778 | 0x16c3a4 |
| Total | 9 | | 428 | 432 | 431 | 468 | 512/512 | 120 B | 108 B |

[comparison.json](comparison.json) retains each comparison and the full
target hex. The earlier probes agree on every byte outside their 24
four-byte link fields. The independent compiler object starts with zero
at all 24 fields. Each `source_offset` indexes [placed.bin](placed.bin)
in table order. The three rows stay first-party ABCI in
`research/byte-windows/fp-abci.json`, including both prior candidates
and the same IDs, starts, exclusive ends and target digests. The
overlap check scans all code shards and inline records. No additional
interval, data credit, component reassignment or milestone is proposed.

## Distinguishing the two eight-byte inputs

[dispatch.py](dispatch.py) calls the existing
[dispatch collector](../RE-009-i3910-a-root-dispatch/map_root.py) over
the redacted image. It checks the 74 capture instructions, five call
edges around `0x2b7f5b0`, the 59 table loads and their dynamic
bindings. Nine slots use four distinct `+24` members to select the
three visitors. The full ELF has 65 incoming relative relocations to
these starts. Only nine root visits are attributed here.

The two eight-byte layouts both use constructor `0x14196d0`. Size and
alignment alone leave the double and word assignments interchangeable.
The independent Exchange serializer at `0x5480950` reads the same nine
displacements from `r15`. For each, the check follows the key literal,
length, load register, argument moves and call, including the helper's
key serializer at `0x57cf860`. [dispatch.tsv](dispatch.tsv) pairs the
observed key spellings with the root slots.

* Two loads go via `xmm0` to `0x5678170`. The next writer `0x4e380c0`
  emits MessagePack binary64 marker `0xcb` and byte-swaps the payload.
* Three qwords go through `0x56736b0` or `0x56771f0` to `0x57d00b0`,
  with unsigned integer markers `0xcc` through `0xcf`.
* Four byte loads reach `0x56783a0`, which combines the value with
  `0xc2` to emit a MessagePack boolean.

These are independent type clues. The root visitors themselves feed
the raw little-endian representation to the buffered leaf. The signed
minimum tag returns 0. An inline copy requires strictly more free space
than the input width. Equality falls back to the shared writer. A
write error is printed and the visitor returns 4. The evidence leaves
the original Rust type names, permitted field values and runtime state
unresolved.

## Predicting all link fields and unwind records

[build.sh](build.sh) rebuilds the existing
[snapshot scalar probe](../RE-009-i3910-a-root-scalars/Cargo.toml)
with locked local dependencies, Rust 1.95.0 and ThinLTO. It saves the
intermediate objects and requests retained link relocations.
[objects.py](objects.py) takes entire compiler sections for the three
visitors, the cold writer and the Error destructor. It checks the
complete local symbol relations before normalizing hash suffixes and
anonymous constant names. [objects.log](objects.log) preserves the
original symbol names and object SHA-256 values.

[outside.py](outside.py) removes all three 176-byte aligned text slots
including padding, the corresponding search rows, FDEs and exception
tables in the same projection. Subject starts and independent compiler
sizes are inputs. Adjacent visible extents locate the omitted records.
The first two functions share a gap between the visible starts
`0x14196d0` and `0x1419a60`. The third lies between `0x1419c90` and
`0x1419df0`. Both gaps fit the compiler's 40-byte linked FDE stride
and 36-byte LSDA. The shared CIE and personality resolve outside the
gaps. Only terminal zero CFI padding may change length. Every search
entry (24 bytes), FDE (120 bytes) and LSDA (108 bytes, 15 call-site
rows) agrees byte for byte after placement.

[predict.py](predict.py) runs on two projections filled with `0x55`
and `0xcc`. Both produce [prediction.json](prediction.json). It searches
for full compiler shapes outside the hidden intervals, ignoring only
link fields. The candidate widths 1, 4, 8, 16, 20 and 32 have 3, 3, 1,
1, 1 and 4 surviving peer writers respectively. The 4-, 16-, 20- and
32-byte templates use disjoint compiler slices from the
[ABCI writer probe](../RE-009-node115-abci-low-root-writers/bodies.bin).
Their nine peers suffice, and dropping any one of the full 13 preserves
the result. No target operands from an earlier comparison enter the
prediction.

| Reference | Predicted VA or slot | Independent check |
| --- | --- | --- |
| `write_all_cold` | 0x64df4a8 | unique 432-byte compiler shape at 0x141adb0 and unique GOT entry |
| `Display::fmt` | 0x64df4b0 | GOT points to 0x5ca84b0 |
| format | 0x44a79d | unique 17-byte compiled diagnostic |
| `__eprint` | 0x64df4b8 | GOT points to 0x5c9b900 |
| Error release, normal and exceptional | 0x141ab00 | peer consensus among 77 fully matched 206-byte destructor copies |
| `_Unwind_Resume` | 0x63f0a50 | imported PLT entry |
| `panic_in_cleanup` | 0x64df4c0 | GOT points to the unique linked runtime signature at 0x1680cab |

Only after prediction, [references.py](references.py) uses the complete
post-ThinLTO object group and the unchanged Storage `verify.check` to
check the actual referents. [records.json](records.json) has 18 code,
three data and three symbol matches across the 24 fields.
[replay.py](replay.py) also reconstructs the earlier wave 3 placement
from the original ABCI input and verifies both historical probes.

## Controls and replay

[controls.json](controls.json) records 20 blocked boundary reads on a
third redaction, 104 bad peer fields, nine changed serializer offsets
and four incorrect vtable slots. Swapping both eight-byte roles across
all tables is internally consistent but produces the wrong programs.
The post-prediction checks reject all 228 alternative Error placements,
48 shifted operands, 24 corrupted referents, shifted or truncated
windows, 4,096 single-bit code changes and 252 metadata byte changes.
[policy.py](policy.py) separately rejects 18 ownership and identity
changes.

From the repository root, with the pinned artifact and Python 3,
pyelftools and Capstone installed, run the following commands. The
second replay additionally needs Linux x86-64, the Rust 1.95.0
toolchain, native build tools and the local vendored dependencies.

```sh
p=research/work-items/RE-009-i3910-scalar36
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
nice -n 17 bash "$p/replay.sh" --rebuild
python3 -B "$p/proposal.py" > /tmp/scalar36-proposal.json
```

The recorded run split these steps across machines. A single offline
Linux compile produced 39 object files. Their hashes agree with
[build.log](build.log). The static extraction and checks ran twice on
those files with Python 3.12.14, pyelftools 0.33 and Capstone 5.0.7.
A second integrated Linux build was skipped when capacity fell.

The standard replay reads frozen compiler objects, recomputes the two
projections and compares every result to the packet and to #115. The
clean build also checks the newly extracted objects, predictions and
compiler records against the frozen files. [build.log](build.log)
records the offline compiler invocation results with checkout and
scratch prefixes removed. [prediction.log](prediction.log),
[references.log](references.log), [offline.log](offline.log) and
[policy.log](policy.log) retain the individual checks. The proposal
generator writes only to stdout. The scope excludes neighboring
helper ownership, the rest of the dispatch list, whole-node linkage
and runtime equivalence.
