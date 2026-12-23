# RE-007 #3916 · Built-in margin tier initializer and lazy storage

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
Addresses are ELF virtual addresses with exclusive ends.

The whole initializer at **0x38dfb50..0x38e00fa** matches after placing 14
relocations. The compiler itself now emits all 19 previously differing
non-relocation bytes. [records.json](records.json) keeps the raw differences,
operand records, both unwind descriptions and the previous negative result.

| Candidate | Equal bytes | Equal outside RELA fields |
|---|---:|---:|
| [Previous Rust](../RE-007-risk-builtin-tier-aligned/) rebuilt in the same run | 1,379 / 1,450 | 1,375 / 1,394 |
| [New Rust object](initializer.bin) in builds A and B | 1,398 / 1,450 | 1,394 / 1,394 |
| [New object at checked #115 addresses](placed.bin) | 1,450 / 1,450 | No mask |

## Reproduce

Run from the repository root with Linux x86-64, rustc and cargo 1.95.0
(LLVM 22.1.2), Python 3.12.3, Capstone 5.0.6 and pyelftools 0.32. The Boat
run used Linux 7.0.0-44-generic. [build.sh](build.sh) uses the vendored
`src/node115-risk-spot-keyed-refresh/Cargo.lock`, SHA-256
`ce244d819a20d67fd5d4a02ec93391ee8b46885c266eaf33bb54a42dbdd894c3`.
It builds the allocator offline, then the previous and new Rust with
`-O -Coverflow-checks=yes -Clto=thin -Ccodegen-units=4` and LLVM import
limit 150. The object builds use a no-op linker. Only a separate test
binary built from the probe runs. The captured node is read as data.

```sh
p=research/work-items/RE-007-risk-tier-115
mkdir -p work
d=$(mktemp -d work/risk-tier.XXXXXXXX)
taskset -c 1 bash "$p/build.sh" "$d"
python3 -B "$p/check.py" "$d" >"$d/offline.log"
cmp "$p/offline.log" "$d/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Only the initial export used `--write`. Replay compares both builds to
each other and to every binary and JSON file before returning success.
The manifest pins the packet including the raw logs.

## Evidence

- Change types: non-ui
- Test results: The commands above passed on the reference plus this packet. Both Rust tests passed. A second fresh build reproduced the same log. The allocator emitted two existing target configuration warnings.
- Proof of change: [check.py](check.py) rebuilds the previous 19-byte discrepancy, checks the new compiler output at identical offsets and tests placement separately. All 26 mutation checks rejected the altered inputs.
- Runtime logs: [Offline ELF comparison](offline.log) from `python3 -B "$p/check.py" "$d"` and [model tests](tests.log) from `"$d/rows" --test-threads=1`.

The [Once dispatch](../RE-002-i3929-elf-margin-cell/) selects the method
at 0x38db280 through vtable slot 0x646ea30. The method calls the first
word of the lazy cell and copies 8,192 bytes. Its initial pointer has
a RELATIVE addend of 0x38dfb50. On the Rust side an absolute relocation
from the same cell offset selects the complete FnOnce symbol. Both the
node FDE and the compiler symbol with its own FDE span 1,450 bytes.

The [loop checks](../RE-007-risk-builtin-tier-init/) cover 256 initially
empty 32-byte deques and 255 replacements. Slot zero stays empty. Each
other slot receives a single zero key with leverage equal to the index,
zero deduction and no upper bound. The zero capacity at each fresh
destination bypasses the old tree cleanup. Construction extends to 255
even though the [resolver](../RE-007-node115-margin-resolver/) uses the
built-in branch only below 50. The checker verifies that threshold and
the separate reference to cell + 50 × 32 at 0x3c41bb6.

## Implementation and comparison

[margin.rs](margin.rs) adapts the MIT probe and retains its
[checked row layout](../RE-007-risk-builtin-tier-aligned/tiers.rs).
Insertion now handles occupied and vacant entries. Each initializer
iteration creates a fresh tree, so only vacant insertion is observed
here. A separate test exercises replacement as a model assumption.
The probe also retains another map user and a reader of the last row.
These choices affect code generation. They do not identify the original
source API. In the compiled initializer only the instruction pairs at
+0x21f, +0x233 and +0x3e4 changed. The comparison neither rearranges
instructions nor masks those pairs.

Placement uses the [previously decoded destinations](../RE-007-risk-builtin-tier-init/verify.py)
and computes symbol, PLT or GOT address plus addend minus field address.
Each of the 14 fields is four bytes. Three PC32 references bind the two
halves of the same constant and the diagnostic at 0x646ebc0, whose
filename resolves to `navigate.rs` at 0x43a956, line 600 column 48.
Six PLT32 references bind five Rust definitions and the
`_Unwind_Resume` stub at 0x63f0a50. Five GOTPCREL references cover
two deallocations, memcpy, unwrap failure and panic during cleanup.
The checker reads the target dynamic relocations and import names.
A one-bit shift in each operand independently survives masking and
fails placement. Seven non-relocation flips fail the object comparison.

| [data.bin](data.bin) offset | VA | Bytes | Evidence |
|---:|---:|---:|---|
| 0 | 0x64fb8f0 | 8,200 | Lazy cell, state dword 3 and four padding bytes after the array |
| 8,200 | 0x458820 | 32 | Empty deque words 0, 8, 0, 0 |
| 8,232 | 0x2d0f80 | 52 | 49-byte LSDA plus three zeros up to the next table |
| 8,284 | 0x121f74c | 92 | FDE after resolving the CIE distance and two PC32 fields |

The first 8,284 bytes agree directly with object sections. Both files
store zeros in the eight-byte pointer field of the lazy cell. The
checker separately binds its initializer and rejects an incorrect
dynamic addend despite identical file bytes. It also rejects one
changed byte in each range. The FDE links to the shared CIE at 0x103d604.
Its personality reference resolves through 0x64efa28 to 0x5cad7b0.
The CIE bytes agree after that binding. The parsed CFA, seven LSDA rows,
six protected calls and landing pads agree. The shared CIE and diagnostic
are checked separately and excluded from the four ranges.

## Results and limitations

The same build reproduces the [five direct and eight nested Rust helpers](../RE-007-risk-builtin-tier-callees/)
with equal parsed unwind records and 7,612 / 8,011 raw bytes matching,
7,607 / 7,607 outside 101 relocation fields. Six references to the
same iterator count once. These are dependency checks only. The nested
large-map constructor at 0x387b360 remains **688 bytes versus 394**
with different CFA and LSDA. It lies outside the one-row path and
receives no aligned-byte credit.

Placement depends on the established #115 layout. Deeper indirect
referents, dynamic implementations, runtime unwinding and whole-ELF
identity remain open. No gate change is requested. Can a Rust build
retain this initializer while reproducing the large-map constructor's
indirect sort call and its full unwind record?
