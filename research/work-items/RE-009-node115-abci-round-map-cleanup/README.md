# RE-009 #3923 | Two map drops in an ABCI round row

Component abci, rust-core dependency. Static ELF VAs in Linux x86-64 node
#115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 49164dcff8. One complete function. No gate change.

## Observation

The [round comparison](../RE-009-node115-abci-history-split-off/README.md)
used opaque drops for the two vectors. Calls at 0x2dfa68d, 0x2dfa6cd,
0x2dfa78d and 0x2dfa7cd reach the same FDE [0x22fc4b0,0x22fc5a8).
The two vector drops 0x2ddec90 and 0x2de2ba0 each call it twice.
See [compiled.json](compiled.json) for the eight rel32 instructions.
The caller at 0x2ddecb6 advances by 0x68 and 0x2ddeccf scales capacity
by 0x68. The row destructor reads words at +8 and +40. Both have a
signed overflow test on negation followed by a zero-capacity path.
Nonzero ring capacities scale by 32 then three at 0x22fc4cc and
0x22fc4fd. The first tree path calls 0x2478910 with row+16.
The second moves tree state into a stack iterator and calls 0x2448aa0
until exhausted. Cleanup at 0x22fc595 drops the second map at +40.

## Interpretation and comparison

[pair.rs](pair.rs) instantiates the repository L1Map twice with different
Rust types for the same 72-byte layout. The second iterator boundary
uses the approach in [vote identity](../RE-009-node115-abci-vote-identity/README.md).
The 20-byte key and 72-byte value are representatives. The observed
96-byte pair stride and tree sizes constrain the layout. They do not
identify domain types. The caller constrains total row size to 104.
The prefix and suffix have unknown contents.

Two Rust 1.95.0 builds agree on the full STT_FUNC, with 224/248 bytes
raw equal and 220/220 equal outside seven four-byte PLT32 or GOTPCREL
fields. [bodies.bin](bodies.bin) preserves the unlinked object bytes.
The checker decodes each reference and checks the source role,
deallocator import, unwind PLT and cleanup panic slot. No vtable or
literal references were observed. It resolves the personality, CIE,
start and LSDA references and checks the CFI at FDE 0x10f07d4 and
all 32 LSDA bytes at 0x20ca48.

The second map drop 0x22fdf30 agrees outside both fields (163/163).
First tree drop 0x2478910 has two pairs of reordered moves (807/821).
Iterator step 0x2448aa0 has different branch layout (140/906).
These two failures are retained in the five-unit control.

## Joint build

Keeping the second vote iterator specialization (32-byte key) available
alongside the 20-byte key in the two-unit vote profile produces the
same parent body and matches all three referenced functions. The checker
resolves exact symbols before removing LLVM promotion suffixes for
reporting. The loop in the parent and the cleanup at 0x22fdf30 both
reference the same iterator symbol. The 32-byte key instantiation is
a build input. It does not establish a 32-byte key in this row.

| Function | Raw equal | Equal outside RELA | LSDA bytes |
| --- | ---: | ---: | ---: |
| 0x22fc4b0 row | 224/248 | 220/220 | 32 |
| 0x2478910 first tree | 821/845 | 821/821 | 16 |
| 0x2448aa0 iterator | 906/938 | 906/906 | 20 |
| 0x22fdf30 second map | 164/171 | 163/163 | none |

The joint records retain both runs' agreed object bytes, all 23 fields,
their decoded destinations and the frame bytes. The row and first
tree object FDEs each have four extra trailing DW_CFA_nop bytes.
The checker validates these zeros and the length difference explicitly.
The other two frame programs have equal lengths. All three exception
tables agree verbatim. No helper credit. Linked placement, original
compilation units and downstream panic and allocator bodies remain
open. Next establish the meaning of the 72-byte payload from insertions.

## Replay

Linux x86-64, Python 3.12, Capstone 5.0.7. From the repository root,
the verifier invokes rustc +1.95.0 --edition=2024 -Copt-level=3
-Coverflow-checks=yes -Awarnings -Clto=thin -Ccodegen-units=5
--emit=obj --out-dir <temporary> pair.rs. The joint comparison adds the iterator reference in a temporary copy
and overrides the profile with -Coverflow-checks=no -Ccodegen-units=2.
No Cargo dependencies
or execution of captured code.

```sh
D=research/work-items/RE-009-node115-abci-round-map-cleanup
python3 -B "$D/verify.py"
(cd "$D" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2ddec90 --stop-address=0x2dded3c artifacts/node/115/hl-node
```

[offline.log](offline.log) records both rejected layout changes.
Without the eight-byte prefix, or with 64-byte values, the complete
248-byte body fails outside RELA. Dropping the suffix preserves the
match. A changed opcode fails, and all seven changed displacements
are detectable by destination even when the masked comparison passes.
