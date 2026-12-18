# RE-006 #3915 · Four TWAP market sweeps

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Orderbook. Base 6cd3e447ba. MIT. Static observations use ELF virtual
addresses and exclusive ends. Do the halt and quote-off paths use the
same two-phase cancellation loop?

## Boundaries and direct edges

| Caller FDE start | Call site | Complete sweep FDE | Filter collector | Finish | Take |
|---|---|---|---|---|---|
| 0x54ca190 | 0x54ca30f | 0x5a164d0..0x5a16b0a | 0x5b90730 | 0x5a17dd0 | 0x5a10250 |
| 0x55c46c0 | 0x55c48d9 | 0x5a16b10..0x5a1714a | 0x5b918f0 | 0x5a18550 | 0x5a10560 |
| 0x54c9c70 | 0x54c9def | 0x5a17150..0x5a1778a | 0x5b90730 | 0x5a18190 | 0x5a10250 |
| 0x55c49c0 | 0x55c4bd9 | 0x5a17790..0x5a17dca | 0x5b918f0 | 0x5a18840 | 0x5a10560 |

The collector field at +0x12d and the two finish fields at +0x1bc
and +0x50c distinguish the four call graphs. The verifier checks one
incoming edge per sweep, both finish calls, the next take call, and
every other call operand. The [halt packet](../RE-006-node115-orderbook-perp-halt-match/README.md)
and [filter packet](../RE-009-node115-orderbook-user-order-filter/README.md)
supply the caller interpretations. The two collector windows already
have registrations. No credit for those, any other helpers or callers.

## Observations and interpretation

The first branch uses the map at tracker +0x38. The filter reads the
word at secondary value +0x10 and collects 32-byte user/ID rows before
any finish call. The sweep copies 20 user bytes and passes the ID from
row +24 and the reason word 0x8000000000000001. After releasing that
vector it pops 40-byte entries via 0x4ecae60 until the word at entry
+8 is zero. The ID comes from +0 and user from +20. The two searches
at 0x57f4ac0 and 0x57f36b0 cover ring representations of the live
maps rooted at tracker +0x18. The tree paths compare 20-byte keys,
then unsigned IDs. A live hit compares value +0 with the same market
and invokes finish with the same reason on equality. Misses and other
markets go into a temporary vector. The last loop pushes those entries
back through 0x4ecb990. A duplicate that becomes stale after the first
successful removal therefore survives this sweep. There is no deadline
test here. These semantic names are inferred.

[sweep.rs](sweep.rs) adapts the MIT allocator and removal logic from
[secondary removal](../RE-006-i3915-twap-secondary/README.md), the
[heap candidate](../RE-006-i3915-orderbook-rebuild-drain-native/candidate.rs)
and the filter packet's iterator wrapper. It uses the digest-checked
[priority range map](../RE-006-node115-priority-range/crate/mymap.rs)
unchanged. Binding the entry and its fields together at pop preserved
the user-copy order. Splitting the removal into a separate function
let the second finish call reuse the popped user's address. Inlining
that logic produced 1642 bytes locally. PIC gives an indirect growth
call at +0x535 where a PIE probe used a direct call. The private finish
projection actually removes the secondary or live order. Its external
Rust emit boundary represents further status and journal work. Tests
record reports in memory. The record payloads, reason alternatives,
context and journal are projections. They do not specify the native
event schema or complete error behavior.

## Comparison and controls

Two fresh Rust 1.95.0 rlib builds give one identical 1594-byte STT_FUNC.
The full FDE census finds exactly the four rows above with all 1542
non-field bytes equal. Before placement 1554, 1553, 1553 and 1553 bytes
agree respectively. The thirteen verified RELAs have addend -4. Signed
PC-relative placement uses the node destinations, including the memcmp
GLOB_DAT slot, sized release and growth RELATIVE slots and the
_Unwind_Resume PLT/JUMP_SLOT. [windows.json](windows.json) records the
compiler symbols, all raw differences, placements and unwind records.
[unplaced.bin](unplaced.bin) preserves the compiler body and
[bodies.bin](bodies.bin) concatenates the four placed bodies in table
order. All 6376 bytes compare equal after placement. No text masks.

Each 36-byte LSDA matches directly. The 32-byte CIE matches after
placing the indirect personality reference at slot 0x64efa28. Each
compiler FDE occupies 88 bytes versus 84 linked. The comparison removes
four trailing zero padding bytes, adjusts the length and places CIE
distance, initial PC and LSDA displacement. All remaining bytes match.
The personality implementation and the whole unwind section remain open.

Pop, push and the two ring searches agree outside their compiler fields.
The local collector is 385 versus 369 bytes. Local finish is 320 versus
955 or 750. Growth, allocator, libc, unwind behavior and the finish
implementations are unresolved. No vtable reference in these four roots.
No acceptance gate change.

Five host tests cover layout, tree and deque paths, stale and duplicate
entries, both market extremes, snapshot traversal across pruning and
absence of a scheduled live row. Per root the verifier checks 1594
single-byte corruptions, 13 wrong destinations (including sibling calls)
and four malformed compiler inputs. No captured program is executed.

## Reproduce from the repository root

```sh
d=research/work-items/RE-006-i3915-twap-sweep
mkdir -p work
python3 "$d/verify.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) retains versions and output. Edition 2024,
256 codegen units, opt-level 3, overflow checks, PIC, save-temps and
LLVM inline threshold 250. Standard library only. To regenerate use
`python3 "$d/verify.py" --write --register` followed by `make catalogue`.
