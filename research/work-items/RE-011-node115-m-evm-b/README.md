# RE-011 / #3918 — EVM transaction wire diagnostic vtables

Can rebuilt Rust objects distinguish the five transaction wire diagnostic
types across repeated tables whose file bytes are identical?

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline fb70a31a1abb64d7b659372828a5ff54f225d06f. Component evm.
The #3918 owned inventory and remaining-relocations packets address code
ownership and code placements. Main already records the 15 expecting methods
and the five literals. Its data registry and shards have no overlap with
these 25 tables. This confirms an open identity gap under the local #3918
mapping. Issue authorship and live tracker state are unverified offline.

## Replay from checkout root

Requires the existing work/index/node-115-fde.tsv. Python 3.12.3,
Capstone 5.0.7, pyelftools 0.32, rustc 1.95.0 (59807616e).
No dependencies outside core for the MIT Rust model. No Cargo graph.

```sh
p=research/work-items/RE-011-node115-m-evm-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/replay.py"
```

Replay runs the following twice with separate temporary directories under
work/ and requires identical object files. The initial capture used
`python3 "$p/replay.py" --record`. Default replay compares all four
outputs without updating them. No captured code runs.

```sh
rustc +1.95.0 --crate-type lib --emit=obj -O -C panic=abort "$p/wire.rs" -o "$dir/wire.o"
```

## Observations

All logged addresses are ELF VAs in hex. Each root's R_X86_64_64 at +8
selects a whole 32-byte compiler section. Its words are null drop, zero size,
alignment one and a zero placeholder with one R_X86_64_64 at +24 decimal.
The method's sole PC32 at +14 has addend -4 and points to the complete
string section. Replay places this displacement as S - (entry + 18),
compares all 25 FDE bytes and checks the literal. No masks.

For each method the exploratory scan followed .rela.dyn back to possible
table bases and searched for RIP-relative LEAs. Replay fixes the observed
consumer sites and method/literal placements. It decodes from each
consumer FDE start to recover the table VA, compares all file bytes and
requires exactly one ELF R_X86_64_RELATIVE at +24 with the designated
method VA as addend. Reverse lookup checks all such relocations for those
15 entries. These are measured placements, not blind linker predictions.
offline.log includes one xref per table, both FDE bounds, raw instruction
bytes, linked methods and rejected neighbors. For example 0x22adea5
references 0x642c718 (Legacy), while 0x642c6f8 has the same raw bytes
and points to the EIP-7702 method instead.

All 25 comparisons reject an adjacent equal-byte table, a method pointer
from another placement of the same type, an eight-byte base shift and
a corrupted alignment. Each method and string also fails at VA +1.
vtables.bin contains only rebuilt sections in candidates.json order.
records.json supplies relative relocation rows. The 800 bytes are proposed
data windows only. No additional credit for methods or strings.

## Inference and limits

The five zero-sized diagnostic implementations reproduce the observed
writer pair loads, indirect tail dispatch through slot +24 and message
selection. This supports a single-method visitor diagnostic layout.
The model does not establish original trait names, full Formatter layout,
the dynamic writer implementation or transaction execution semantics.
Consumer coverage is sampled. No module denominator, gate, shared registry,
runtime or whole-node claim. Replay checks non-overlap before integration.

Initial make verify on bf0aa9064 stopped at tools/elf_index.py. Following
the main fast-forward, make doctor and make verify passed on the baseline
above before packet registration. No shared files were repaired here.
