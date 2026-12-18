# RE-006 #3915 · Per-user cancellation and filtering

Orderbook, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs with exclusive ends. Reference baseline f69ed346ca.
Does the user-map removal left opaque by the
[per-user cancellation probe](../RE-006-i3915-book-user-cancel/README.md)
also convert a short tree on a miss? Does cleanup use the same absence
test as the caller? Can the same specialization also retain unlisted users?

## Evidence

| Complete extent | .eh_frame FDE | LSDA | Caller starts and call offset | Result stack offset | Present cleanup |
| --- | --- | --- | --- | --- | --- |
| 0x4ddf270..0x4ddf54d | 0x12fa9b8 | 0x379644 | 0x58f40f0 and 0x58f46b0 +0x278 | +0x38 | 0x5957df0 |
| 0x4ddc580..0x4ddc85d | 0x12fa4dc | 0x379460 | 0x58f43e0 and 0x58f49a0 +0x258 | +0x40 | 0x5957d20 |

Both caller pairs compare the first returned word with 2^63 and skip
cleanup on equality. Their direct calls are reachable from the four
registered book entries. All 168 instructions of each removal are
reachable from entry or the LSDA landing pads allowing calls to return.

* The overflow branch on negation at +0x2a selects tree storage for
  2^63. After the tree call at +0x3c, +0x41 reloads length. The test at
  +0x45..+0x57 requires tree storage and unsigned length below 32.
  Length 31 qualifies and 32 does not. The result tag is never tested
  on this path before conversion, so even a tree miss can demote.
* +0x65 and +0x6d clear root and length. The collector at +0x197
  consumes the detached tree. The call at +0x1ae receives the old map
  payload at map +8. On unwind from that call, landing pad +0x299
  installs the same 19 bytes of assignments as +0x1b3. Collector unwind
  reaches +0x2b1 without installing. Both paths test the optional result
  at +0x2be and skip destructor +0x2ca on the same sentinel. A second
  panic reaches +0x2d7.
* Compact search calls 0x57f7bd0, whose +0x39 loads comparison length
  20. The miss at +0xd1 writes the sentinel directly and exits.
  A hit wraps head plus index at capacity, multiplies by 112 at +0x101,
  and reads the value starting at +24. +0x154 compares the two move
  lengths. +0x1de updates the head on the prefix move. +0x1e8 calls
  0x580ccd0 and +0x1f0 commits the reduced length.

### Filtering both forms of the book user map

| Complete extent | FDE | LSDA | Caller and offset | retain_mut | ExtractIf::next |
| --- | --- | --- | --- | --- | --- |
| 0x4de1240..0x4de15dd | 0x12facf8 | 0x379788 | 0x5942dc0 +0x2ca | 0x57f0a90 | 0x51506d0 |
| 0x4de3340..0x4de36dd | 0x12faf90 | 0x3798a8 | 0x5943f40 +0x2ca | 0x57f2020 | 0x51509f0 |
| 0x2dcf030..0x2dcf3cd | 0x11a5f30 | 0x2826e8 | 0x2425d20 +0x3b8 | 0x24c10a0 | 0x239c260 |
| 0x2dcf3d0..0x2dcf76d | 0x11a5f84 | 0x282708 | 0x2425870 +0x3b8 | 0x24c08f0 | 0x239c580 |

The last two callers are the per-book closures from the
[user state pruning study](../RE-006-user-states-prune-115/README.md).
They take the map address from R12 +0xe8 at +0xf9, save it at +0x101
and reload it at +0x3b0. RSI points to the local set at stack +8.
The selected callee comparisons cover both map representations,
including the compact branch. They do not cover construction of the
set, the parallel traversal or the full closures.

The first two callers save their second argument in R14 and inspect +0xe8.
+0x149..+0x150 saves that field's address, +0x2c2 reloads it into RDI
and +0x2bf passes a local set in RSI. Attribution to the book user map
is inferred from this offset, the 20-byte key, 88-byte value and the
same three helper targets as each removal. The first row shares collector
0x5b740b0, empty-tree cleanup 0x524c780 and account drop 0x4dfb880 with
0x4ddc580. The second shares 0x5ba5650, 0x52472e0 and 0x4dfb950 with
0x4ddf270. Caller reconstruction is outside these comparisons.

The [retain predicate study](../RE-001-i3917-bridge-retain-predicates/README.md)
identified all four pairs of l1-shared helpers. The probe keeps keys absent
from the supplied set. This build independently agrees on all bytes
outside the helpers' own relocation operands, 68 bytes for retain_mut
and eight for ExtractIf::next. No helper is counted again.

* The compact arm calls retain_mut at +0xa2. The tree arm descends the
  left edges and calls next at +0x1f6 and +0x28f. The value at row +24
  (stack +0xd0) signals exhaustion with 2^63. Otherwise +0x284 destroys
  the extracted account. +0x29c loops to +0x220.
* The compiler duplicates the post-filter storage check. Both +0xb1
  and +0x2a8 compare the length with 32 unsigned. The +0x135/+0x31f
  collector and +0x162/+0x34d tree destructor pairs have identical
  destinations within a copy. +0x352 installs 32 bytes. During unwinding
  from either destructor, pads +0x37d and +0x37b also install 32 bytes
  before resuming at +0x398. All 193 instructions are reachable from
  entry or those pads with returning calls.

### Cancellation with inline tree search

| Complete extent | FDE | LSDA | Caller and offset | Occupied removal | Present cleanup |
| --- | --- | --- | --- | --- | --- |
| 0x2dcb040..0x2dcb4a5 | 0x11a59b4 | 0x2824e4 | 0x23e33b0 +0x258 | 0x26e0140 | 0x243a250 |
| 0x2dcc500..0x2dcc965 | 0x11a5ba4 | 0x28259c | 0x23e3680 +0x448 | 0x26e0540 | 0x243a2c0 |

Both callers read the book's +0xe8 field and test the returned sentinel
at stack +0x40 and +0x30 respectively. The second caller remains
unmatched. Within the two removals the load at +0x61 uses a GLOB_DAT
slot at 0x64dfb50 for memcmp. +0xb0 sets length 20 before +0xb8 calls
R13. Keys start at node +0x3d0 and child pointers at +0x4b0. The tree
hit calls remove_kv at +0x149. Compact search at +0x10b and wrap_copy
at +0x36f target 0x24c6ea0 and 0x24da350. +0x273 tests length
against 32. The collector at +0x312, tree drop at +0x334 and account
drop at +0x452 share their targets with 0x2dcf030 and 0x2dcf3d0,
respectively. Collector unwind enters +0x439. Tree drop unwind at
+0x420 repeats the normal 20-byte install sequence from +0x339.
+0x446 checks the result before account drop. A second panic reaches
+0x45f. Only the alignment NOP at +0xdc is outside the reachable
instruction set, including the three pads, in each 243-instruction body.

## Implementation and comparison

[roots.rs](roots.rs) specializes the MIT hybrid map from
[priority range](../RE-006-node115-priority-range/crate/) with a
20-byte ordered key and an 88-byte owning value. The probe asserts the
layout. The cleanup at 0x4dfb950 calls through field +64, frees storage
with eight-byte elements at +0 and tests a hybrid map at +32.
These support a layout projection only. The inner key/value types and
field names remain hypotheses. [verify.py](verify.py) uses the same
demotion invariant and out-of-line tree removal as the
[level probe](../RE-006-level-remove-4dde9a0/README.md).
The added Install guard writes the collected rows on normal and
exceptional exit from dropping the empty tree, with exclusive access to
the map. It is a reconstruction choice. The original source is unknown.
Omitting the compiler hint that taking the payload preserved the Large
variant produces 755 bytes for removal. Retention stays at 925 bytes.

[windows.json](windows.json) preserves the unlinked symbols, hashes,
RELA fields, bindings, helper bytes and unwind records. [offline.log](offline.log)
lists every difference. The first variant retains a separate remove_tree
function. The second calls tree.remove directly for the last pair.
Two builds of each variant agree. Unplaced agreement is 707/733,
708/733, 897/925, 897/925, 890/925, 890/925, 1,090/1,125 and 1,090/1,125
in table order. Each removal has seven PLT32 calls and one GOTPCREL
cleanup call. Each inline search adds one GOTPCREL load. Each filter
has nine PLT32 calls. S+A-P with A=-4 gives 7,416/7,416 equal bytes
after placement, up from 7,169 before. Call destinations are read from
#115. The GOT slot at 0x64df4c0 resolves to 0x1680cab. No text masks.
The four filters share one compiled symbol. Each removal pair shares
one symbol. Each distinct FDE is counted once. Frame instructions and
LSDA agree after checking CIE, personality and frame references.
Swapping any one differing destination within each pair
fails. Additional controls reject shortened code, mutations of every
relocation, stride, threshold, result, install, cleanup, CFI and LSDA.

### Separate rust-alloc comparison

A third build uses four CGUs, direct tree removal and an extra root for
Vec::reserve on u8, u64 and u128. This keeps the reserve helper generic.
Without the root, the 864-byte trial lacks the alignment and element
size arguments at +0x27f and +0x284. With it, two builds agree and one
SpecFromIter symbol reproduces the two collectors below. The input is
an owning BTreeMap iterator. The result is a Vec, used to form the
compact deque. These bytes are dependency coverage only.

| Extent | FDE | LSDA | Removal +0x312 | Filter +0x135 and +0x31f | Unplaced |
| --- | --- | --- | --- | --- | --- |
| 0x234f350..0x234f6c0 | 0x10faeb0 | 0x211a58 | 0x2dcb040 | 0x2dcf030 | 801/880 |
| 0x2361ce0..0x2362050 | 0x10fca4c | 0x212c40 | 0x2dcc500 | 0x2dcf3d0 | 799/880 |

+0x13 reads count at iterator +64. +0x17 scales by 112. +0x25 checks
count against floor(isize::MAX/112) unsigned. Equality continues,
one above reaches handle_error. +0x3a skips allocation for zero.
+0x126 advances the tree cursor. +0x160 scales the value index by 88.
+0x21d tests for exhaustion before dropping leftover accounts. The
normal and cleanup drops target the same account destructor used by
the corresponding cancellation caller. Each of the 193 instructions
is reachable including exception edges. The short-table reader used
above only loads 40 bytes. The local collector decoder checks the
82-byte call-site table in the complete 96-byte LSDA, including all
14 entries. Both frame programs and LSDAs agree.

Each body uses 14 PLT32 and nine GOTPCREL placements, all S+A-P with
A=-4. The latter bind allocation failure, malloc and cleanup panic.
All 1,760 bytes agree after placement. The log retains each field and
rejects the other copy's destructor destinations, changed count limit,
alignment, row width, relocation, frame and exception bytes. Allocator
equivalence and transitive helper identity remain unresolved.

## Reproduce

From repository root on Linux x86-64 with work/ available. Python 3.12,
Capstone 5.0.7, pyelftools 0.33, rustc +1.95.0 (59807616e), edition
2024, -O, checked overflow, eight CGUs for the map and four for the collector. The rlib uses PIE and LLVM
inline-call-penalty=25. The staticlib uses ThinLTO. Exact direct rustc
arguments and the allocator input are in build(). No captured or
probe execution. Initial export used --write redirected to offline.log.
Registration uses --register followed by make catalogue.

```sh
p=research/work-items/RE-006-user-remove-4ddf270
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --rebuild >work/user-remove-rebuild.log
cmp "$p/offline.log" work/user-remove-rebuild.log
python3 -B "$p/verify.py" >work/user-remove-replay.log
tail -n+2 "$p/offline.log" | cmp - work/user-remove-replay.log
```

## Results and limitations

All ten selected windows match after placement, 7,416 first-party
bytes and 1,760 rust-alloc bytes. Before placement 8,769 of 9,176
bytes agree and no complete window matches. Search and wrap_copy match
outside 20 and 36 relocation bytes. Occupied removal matches outside 40
relocation bytes. Other helper lengths in the eight-CGU builds versus #115 are
366/717 for out-of-line tree removal, 774/783 for collection (774/880
for the last two filters and both inline removals),
194/203 for tree destruction and 589/202 for account destruction.
No transitive credit. No vtable dispatch or additional constant data
in these ten bodies. Original build partitioning, nested ownership,
runtime behavior and component identity remain open. No gate change.
Next compare the account cleanup projection against the +32 field
destruction path at 0x4dfb950 and 0x4dfb880.
