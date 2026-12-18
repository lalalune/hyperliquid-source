# RE-001 #3906 foundation — TWAP state insertion at 0x2dc6610

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference b20e882b0f. Does the state record inferred from the TWAP builder
and writer reproduce the full insert, its two representations and cleanup?
**Relocation-qualified.** The 2,115-byte Rust insert with one shared
ring bounds check agrees outside its 22 object relocation fields. The
six callee roles remain partial. No helper or gate credit.

## Reproduce

From the repository root on Linux x86-64, with Python assertions enabled,
binutils, Capstone and pyelftools. Use four fresh build directories.

```sh
p=research/work-items/RE-001-foundation-insert-2dc6610
bash "$p/build.sh" work/state1
bash "$p/build.sh" work/state2
python3 "$p/census.py" work/state1 work/state2 --qualified >work/state.log
cmp "$p/qualified.log" work/state.log
bash "$p/negative.sh" work/state3
bash "$p/negative.sh" work/state4
python3 "$p/census.py" work/state3 work/state4 >work/state-negative.log
cmp "$p/offline.log" work/state-negative.log
python3 "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2b7e439 --stop-address=0x2b7e570 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2dc6610 --stop-address=0x2dc6e53 artifacts/node/115/hl-node
```

MIT static probe with rustc 1.95.0, LLVM 22.1.2, opt-level 3, overflow
checks and ThinLTO. No Cargo dependencies. The link permits unresolved
allocator calls to obtain final objects. Never execute the outputs.
The log retains versions, source hashes, complete body hashes, operands
and compact disassembly. The build borrows the L1Map from
RE-001-node115-foundation-l1map-insert-calls and allocator from
RE-001-foundation-entry-2dba5e0. It changes only a scratch copy. The
vacant path shares the final row borrow, with a separate function for
tree insertion. The comparator adapts the
RE-001-foundation-insert-2dbe480 extraction and the RE-008-node115-l1map-entry-layouts
import and rel32 checks.

## Evidence

ELF VAs. The direct call at 0x2b7e545, bytes `e8 c6 80 24 00`, is
instruction-aligned from the caller FDE [0x2b7d0a0, 0x2b7ee4f).
It is the sole rel32 call found. Indirect callers remain open.
The target is [0x2dc6610, 0x2dc6e53), FDE 0x11a54d0, LSDA 0x282218.
RE-004-node115-twap-state-number-text traces this caller's map to
the twapStates field and gives offsets for its twelve fields at writer
0x2ed8740. This probe uses that evidence for the layout hypothesis.

The tree length test at +0x36 uses 32. The ring test at +0x205
compares to 63. At +0x2b1 the key precedes 120 bytes of state.
The two ring cleanup loops stride by 128. The tree search at +0x51f
reads the count at +0x58a, compares unsigned eight-byte keys and steps
by 120 through the values. The cleanup at +0x80e reads the capacity at
value +16 and conditional pointer at +24. The absent result at +0x725
writes the 64-bit word 2. The two bounds errors use the same
`base/src/l1_map/entry.rs` Location (64,17) at 0x642faf0.

The inferred representation uses Option<f64> at zero, String at +16,
Option<Trigger> at +40 and a byte for side at +116. Static assertions
cover every field offset, stride and Option size. These are layout
witnesses. The nominal types, validation of side and original source
ordering remain unknown.

## Comparison

The two independent builds agree on the code, symbol, relocations,
unwind and compared helper bodies. 2,027/2,115 bytes agree raw.
All 2,027 bytes outside the 22 four-byte RELAs agree. qualified.log
records the 22 destinations, including the free slot at +0x392.
The target comparison rejects every single low-bit mutation and both
one-byte extent changes.

The new vacant path returns a map and index for compact rows. For tree
inserts, compact consumes the occupied entry and borrows the tree edge
by mutable reference. Only a compact result reaches row_mut. This moves
the 32-byte output into temporary space available on the tree path.
These source choices are layout hypotheses. The object and target checks
do not rely on compiler lifetime metadata.

The census used the commands above with `--write` in place of `--qualified`
for initial creation of bodies.bin and census.json. Only the qualified
object supplies the registered bytes. Registration used
`python3 "$p/register.py" --write` then `make catalogue`.

### Earlier build retained as a negative control

With separate row checks, 1,899/2,115 bytes are equal raw (offline.log).
All 22 object RELAs have width four and addend -4 (PC32, PLT32 or
GOTPCREL). Twenty-one field positions coincide. At +0x31d the target
moves rbx to rax and jumps to the bounds test at +0x71f. The candidate
checks rbx immediately and branches to the same success and failure
blocks. The free-slot load moves from +0x38f to +0x396 before alignment
at +0x3a0 absorbs the seven bytes. Its operand therefore starts at
+0x392 in the target and +0x399 in the object. Both correspond to
0x64df4a0. Masking +0x399 would hide target padding. The target and
candidate do agree on all three tree argument addresses at +0x6f3
(rsp+0x20, rsp+0xa0, rsp+0xd0) and the zero discriminator test.

### Unwind and helper checks for both builds

The LSDA agrees for the compiled section length. The CIE agrees apart
from the personality operand. FDE range, augmentation length and CFI
agree excluding CIE, PC and LSDA links and trailing zero padding.
The comparator accepts the unchanged object control and rejects both
one-byte length changes and all 2,115 single low-bit flips.

| Direct callee | Target bytes | Object bytes | Observation |
|---|---:|---:|---|
| 0x2363bf0 | 917 | 825 | tree to Vec, unequal |
| 0x2449d10 | 938 | 938 | iterator, only 140 raw equal, branch differs at byte 23 |
| 0x24ca6c0 | 289 | 289 | ring search, raw equal |
| 0x23aaf20 | 392 | 391 | collect into tree, unequal |
| 0x24bfc20 | 346 | 345 | ring insert, unequal |
| 0x26dd870 | 433 | 433 | tree insert, 401 raw equal, eight 4-byte RELAs |

The last comparison checks every non-field byte and fixes the eight
observed destinations in the replay. All 289 and 433 one-bit controls
are rejected. No helper or twin credit. Destination checks do not
establish transitive identity, allocator implementation, panic data
placement, vtables, link layout, whole-ELF identity or runtime behavior.
Next isolate why the equal-length iterator takes a different early branch.
