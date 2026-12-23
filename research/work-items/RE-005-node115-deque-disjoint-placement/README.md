# RE-005 #3907 · Deriving the second deque size pass from its neighbors

**Question.** Can the five unlinked instruction operands of the 536-byte
Rust section be determined before reading the corresponding #115 function?

**Result.** Yes for this one `serialization` window, allocated to
`vendored-crates`. The [unplaced section](unplaced.bin) agrees at 519/536
bytes, including 516/516 outside the five relocation fields. The [placed
section](linked.bin) agrees at 536/536 bytes without any mask. The 17
changed bytes lie entirely within the 20 relocation bytes. The denominator,
first-party byte count and full-scope acceptance gates are unchanged.

The input is Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
The previous [candidate](../RE-005-ser-a-deque-size/) and [mapped
inventory](../RE-005-node115-serialization-mapped-inventory/inventory.tsv)
supply the bounded question. The old comparison had already published the
destinations. Independence here concerns the replay's inputs and computation.

## Evidence

The [replay](verify.py) accesses the ELF through a checked, unbuffered
reader. It refuses any read overlapping file offsets
`[0x24e7860, 0x24e7a78)`, including reads beginning outside the interval.
The file mapping agrees in `.text` and the file-backed PT_LOAD segment.
The corresponding ELF VAs are `[0x24e8860, 0x24e8a78)`. The
`.eh_frame_hdr` lookup, FDE at `0xd1b2d4`, CIE at `0xca6ed8`, initial PC,
range, zero augmentation length and CFA program agree with the probe.
The reader checks frame boundaries for each disjoint function. Capstone
decodes complete bodies and checks internal jump boundaries. All addresses
below are ELF VAs unless marked as offsets.

The sole caller seed is the 205-byte composite at `0x2702730`. Its direct
calls at `0x270277f` and `0x27027d1` select the first and second deque.
The alternate branches call `0x2455c00` and `0x2455870`. The
[comparison](comparison.json) includes the FDEs, file offsets, source
hashes, instruction bytes and precise call or RIP-relative references.

| Offset in second deque | ELF type | Disjoint observation in first deque | Derived operand target |
| ---: | --- | --- | --- |
| 45 | PLT32 | `0x24e82cc` calls the length encoder | `0x29360e0` |
| 348 | PLT32 | `0x24e83fd` calls the four-word encoder | `0x2788050` |
| 376 | PLT32 | `0x24e8419` calls the same encoder | `0x2788050` |
| 526 | PC32 | `0x24e84a5` loads a Location into RDI | `0x643b688` |
| 532 | GOTPCREL | `0x24e84ac` calls through the overflow slot | `0x64df520` |

Each 900-byte tree has the same direct call sequence and final overflow
pair. The composite also selects that pair. All four calls in the 151-byte
helper select the 155-byte length encoder. The helper bodies are checked
against the original Rust probe with their own operands resolved from those
outside functions. They add no new window here.

The Location pointer has an R_X86_64_RELATIVE addend of `0x439c31` and
identifies the 37 bytes of `z_forks/bincode-fork/src/enc/write.rs`, line 78,
column 9. The length encoder uses a different record at `0x6440bd8` with
the same path and coordinates. The sibling, both trees and caller
disambiguate these two addresses. The GOT slot resolves to the 25-byte
addition-overflow helper at `0x1681da0`, which loads the 28-byte
`attempt to add with overflow` message and calls through `0x64df6b8` to
`0x1680e80`. The latter boundary ends the check.

## Implementation and comparison

[Source metadata](source.json) retains only the original unplaced probe
sections' sizes, names, offsets, hashes, ELF relocations and unwind
metadata. The measured source is exactly bytes 0 through 535 of the
earlier [Rust output](../RE-005-ser-a-deque-size/bodies.bin). The verifier
uses the five original zero-filled fields, checks each symbol role and
instruction form, and encodes signed little-endian `S + A - P`. Here `A`
is −4, `P` is the VA of the field, and `S` is the direct callee, Location
or GOT slot as appropriate. No opcode or other byte is changed. The
resolver returns immutable bytes and their hash before reading either
the withheld span or the old records containing bindings. Then the verifier
checks the whole-ELF hash, original metadata projection and raw comparison.

[record.rs](record.rs) is an independent second compilation of the two
wrapper shapes using the existing MIT [size model](../RE-005-ser-a-deque-size/harness/z_forks/bincode-fork/src/enc/write.rs).
The six-CGU probe is built directly with rustc and the target sysroot.
The original Cargo probe retains its [lockfile](../RE-005-ser-a-deque-size/harness/Cargo.lock).
Each fresh [object extraction](compiler.json) checks the two wrappers in
one object refer to identical symbols in order and resolves the compiler
Location through its file relocation. The new probe has its own mangled
names. It reproduces the original 536-byte section and all field offsets,
types and addends with the extra LLVM sink pass. The default build instead
reproduces the sibling, with exactly nine wrong bytes at offsets 408–416
of the second wrapper. Adding sink leaves nine wrong bytes at offsets
407–415 of the first wrapper. Both results remain visible.

The size pass reads the logical length at +24, charges 20 at `0x24e8978`,
measures two four-word groups, increments the trailing byte charge at
`0x24e89f7`, then advances the row cursor by 96 at `0x24e89fd`. Both
overflow checks branch to `0x24e8a6b`. The Rust container and field
names are interpretations of this shape. The profile used by the
original compiler, whole-program Location sharing, the caller and helper
link layout, and runtime behavior remain unresolved. The next question
is whether a single compilation reproduces both counter/cursor orderings.

## Reproduce

Run from the repository root with Python 3.12, Capstone 5.0.7 and
pyelftools 0.33. For the two isolated object builds, install rustc 1.95.0
and its `x86_64-unknown-linux-gnu` target beforehand. [rebuild.py](rebuild.py)
contains the exact Rust command arguments, including edition 2021,
opt-level 3, overflow checks, ThinLTO, symbol mangling v0 and the two
sink settings. Builds write only temporary compiler output. The static
replay requires no compiler, FDE index, network or execution of any native
probe or capture.

```sh
p=research/work-items/RE-005-node115-deque-disjoint-placement
python3 -B "$p/verify.py" --rebuild
python3 -B "$p/verify.py"
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

[Offline results](offline.log) include two clean builds and a separate
static replay. Controls reject crossing the read barrier, incorrect FDE or
CFI, a mutated tree call, altered dynamic references, a missing relocation,
the wrong symbol, changed addends, occupied fields, five wrong placements
including the alternate Location, and one-bit changes at each byte position.
