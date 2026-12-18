# RE-001 #3929 — duplicate-key iterator at 0x36576c0

Static Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `19867c072255e95a838f735d3df8da4567577522` plus this lane's
collection-drops packet. This empty-attribution entry in the s3 FDE ledger
belongs to rust-alloc. Foundation is the registry allocation. No gate requested.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3, Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0 (59807616e, LLVM 22.1.2).

```sh
d=research/work-items/RE-001-node115-residual-dedup
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 "$d/check.py"
objdump -d -Mintel --start-address=0x36576c0 --stop-address=0x36578d8 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3557758 --stop-address=0x355778c artifacts/node/115/hl-node
```

The checker builds the layout probe twice in separate temporary directories
under work/ with rustc +1.95.0, edition 2021, opt-level 3, overflow checks,
16 codegen units, ThinLTO, LLVM inline threshold 350 and object emission.
It compiles the repository's sysroot-btree-fromiter-census jem_abi rlib
directly. No Cargo graph or execution. The checker reuses collection-drops
for ELF unwind parsing, PLT checks and comparison with decoded destinations.
Use the same command with `--register` to regenerate the two binary comparison
inputs and upsert the alloc shard. The threshold is a probe parameter. At 225
the same layout emits 445 bytes, a rejected control retained in comparison.json.

## Evidence

All addresses are ELF VAs. The s3 entry at [0x36576c0, 0x36578d8) has
a 536-byte .eh_frame extent. The direct call at 0x3557761
(`e8 5a ff 0f 00`) in the FDE starting at 0x35575b0 follows an entry store
and counter increment. The caller checks the returned niche at +8, then
compares a node length to 11. Compare the bulk_push attribution in
RE-008-alt-vote-trackers, whose alternative layout witnesses do not
identify the original concrete type.

At 0x3657776 the input pointer advances by 48. At 0x36577e4 the next
entry is buffered. After testing the sentinel 0x8000000000000001 the
code compares the 8-byte keys at 0x365781c. An unequal key returns the
older entry. An equal key drops the older value and keeps scanning. The
tree branch constructs iterator state before calling 0x3939710. The ring
branch calls 0x458ca60 and multiplies capacity by 64 before deallocation.
The successful Rust witness collects a Vec of pairs into a BTreeMap.
Its nested Result types model the tree and deque layouts. Neither the
logical value type nor its domain is established.

## Implementation and comparison

The complete STT_FUNC for alloc's DedupSortedIter::next has 518/536 bytes
equal before masking, 516/516 equal outside five object relocations.
One relocation-qualified FDE, zero raw-equal FDEs. bodies.bin is the
unmodified object section. comparison.json retains both hashes, symbol,
all differing offsets, object relocation names and target call destinations.
The two builds agree, including the relocation records and unwind bytes.

| Offset | Four-byte object field, addend -4 | Target |
| --- | --- | --- |
| 0x9b | PLT32 tree IntoIter drop | 0x3939710 |
| 0x173 | PLT32 VecDeque drop | 0x458ca60 |
| 0x190, 0x20c | GOTPCREL sdallocx | slot 0x64df4a0, RELATIVE to 0x635de30 |
| 0x214 | PLT32 _Unwind_Resume | 0x63f0a50 via JUMP_SLOT 0x64ee178 |

The checker requires the decoded call sites and destinations as well as
the masked comparison. A one-byte truncation, mutations in the entry and
last call opcode regions and mutations of each relocation are rejected.
The 24 bytes of the object exception table agree at 0x2b98b4. The FDE
range and augmentation size agree, and the CFI agrees apart from four
extra trailing zero DW_CFA_nop bytes in the object. The record length,
CIE pointer, initial location and LSDA pointer are outside this equality.

## Results and limitations

The call targets have real FDE starts. The 16-unit build emits 1,180 vs
1,797 bytes for the tree destructor and 516 vs 262 for the ring destructor.
A separate two-unit build of the same Rust source, with LLVM's default
inlining threshold, reproduces the full ring helper at 0x458ca60 twice.
Its 226 unmasked bytes agree. All nine call operands resolve as recorded
in ring_control, including four row drops at 0x452dd80 and a cleanup
dropper at 0x45338c0. This is a separate build control outside the lane.
Neither helper receives additional coverage credit. The allocator implementation,
CIE personality, final linking, caller identity, whole ELF and runtime
behavior remain open. No vtable calls appear in this extent. Next test the tree helper
with an explicit BTreeMap iterator drop witness at lower import limits.

## Second s3 empty extent — BTreeSet collection at 0x2eed380

The integration queue also received `node115-info-capped-markets-2eed380`
for this interval. The comparison here is a control. Only 0x36576c0 is
registered by this packet, so the two builds cannot count twice.

The same checker covers [0x2eed380, 0x2eed480), another full FDE owned
by rust-alloc in #115. Source reference `42f46792e2`. Reproduce both
records with the commands above. Additional focused disassembly:

```sh
objdump -d -Mintel --start-address=0x2a4eb9d --stop-address=0x2a4ebe7 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2eed380 --stop-address=0x2eed480 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2eec960 --stop-address=0x2eecaa6 artifacts/node/115/hl-node
```

The checker decodes calls at 0x2a4ebe2, 0x2a4ed6f and 0x2b81488.
Before the first call the caller stores five words (pointer, zero,
length from +16, pointer, pointer). The callee copies 40 bytes into its
stack frame. Its first helper at 0x2eec960 multiplies the word at +80
by 10,000, adds an index, tests a predicate, then uses quotient and
remainder to access a 32-byte row and copy bytes. The outer function
handles lengths zero and one separately. At length 2 through 20 it
uses insertion sort. At 21 or more it calls through a GOT slot.
The bulk builder consumes entries with a stride of 24.

nameslib.rs models the iterator with a range, map, filter and map yielding
owned strings. The predicate and fallback are layout witnesses. The
Vec collection helper differs in size (1,186 vs 987), so neither the
exact mapping nor the original element type is claimed. The probe
identifies the outer BTreeSet FromIterator specialization. With the same
toolchain, optimization, overflow checks, ThinLTO and 16 units as above,
but default LLVM thresholds, the single-crate control emits 255 bytes
and calls driftsort_main directly (PLT32). Compiling sortlib.rs as an
rlib with embedded bitcode and retaining its String slice sort via
`--cfg shared_sort --extern sortlib=...` yields a GOTPCREL call.
No recovered crate graph is implied.

Two builds agree on this complete 256-byte symbol at bodies.bin offset
536. There are 231 equal bytes raw, 228/228 outside seven four-byte
relocations with addend -4. The checker decodes every operand and
rejects truncation, mutations at offsets 0 and 0xb8 and changes in every
relocation. The 20 LSDA bytes at 0x28fdc4 agree. The same four additional
object CFI padding bytes and pointer exclusions apply here.

| Offset | Object reference | #115 destination |
| --- | --- | --- |
| 0x31 | PLT32 Vec SpecFromIter | 0x2eec960 |
| 0x74 | PLT32 bulk_build_from_sorted_iter | 0x2f08dc0 |
| 0xa4 | GOTPCREL sdallocx | 0x64df4a0 to 0x635de30 |
| 0xcc | PLT32 insertion_sort_shift_left | 0x2eda090 |
| 0xe2 | GOTPCREL driftsort_main | 0x64e8b58 to 0x2eee500 |
| 0xf4 | PLT32 Vec of String drop glue | 0x2eee420 |
| 0xfc | PLT32 _Unwind_Resume | 0x63f0a50 |

Equal lengths alone for the bulk builder, insertion sort and cleanup
do not establish their identity. In particular the registry also uses
a RawArgs layout label at 0x2eee420. The next question is which predicate
at slot 0x64e5a78 determines the original Vec helper. Across both primary
records there are two relocation-qualified FDEs, 792 bytes, zero raw
matches and no gate change.
