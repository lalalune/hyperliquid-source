# RE-007 #3916 · Spot balance debit and distribution at 0x5aefb10 and token tracker 0x3c003c0

Risk, Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 5f7d912e51. What limits the debit, and in what order are the
recipient and pool credits made? What does each credit record? Two functions in
RE-007-node115-risk-mapped-inventory. Debit extent mismatch, tracker qualified. No gate change.

## Evidence

ELF VAs, exclusive ends. FDE 0xfcc310 describes [0x5aefb10,0x5aefea7),
919 bytes. Decoding from 0x555ad20 reaches a call at 0x555bb39.
Decoding from 0x555bee0 reaches 0x555ccf9. Both target this entry.
The first caller loads rdx from +136, rcx from +96, and copies 21 bytes
from +144 for r8. It also pushes a word. The wrapper does not read that
stack argument. The probe covers the six register arguments.

* The four calls at +0x34, +0x3c, +0x53 and +0x5b take the user map
  at +0x370, user and token through 0x4ef4a80, 0x582c1a0, 0x4dc9f80
  and 0x4da7b80. The last pointer supplies total and hold at +0 and +8.
  Names and unsigned wei units follow the matching offsets and operations
  in RE-007-node115-risk-spot-hold-release. No decimal conversion here.
* The LEA at +106 decimal wraps hold plus requested. The next comparisons
  require the sum to be at most total and at least hold. Otherwise use
  total minus hold. Borrow reports zero through slot 0x64e4ea8 with
  impl_wei.rs line 6 and floors the amount at zero. At +168 decimal
  the new hold is stored before the total debit. A checked subtraction
  failure reaches 0x5aefe0f with spot_clearinghouse/types.rs line 159
  column 50. The hold is then reduced by the paid amount.
* At 0x5aefbea a zero first word of r9 skips the first credit. A negative
  signed word at either +0 or +8 also skips it. Otherwise a nonzero
  r8 byte enables the recipient at r8+1. Its amount is the lesser of
  paid and the positive first word. The first credit still looks up
  the row and calls 0x3c003c0 when paid is zero.
* At 0x5aefcd1 slot 0x64e4eb0 resolves to 0x3d4e900 with metadata
  at +16, token and remainder. See RE-010-node115-exchange-spot-settlement
  for the metadata logic. The wrapper tests a dword against 1, copies
  the 20-byte address from +8 and reads the amount at +32. It credits
  the full returned amount before subtracting it from the remainder.
  A larger returned amount therefore reports a subtraction failure and
  leaves zero for the pool. Such a return is a fixture, with reachability
  under valid metadata unresolved.
* Both credit paths repeat the four map calls and pass +0x590, a copy
  of the address and the token to 0x3c003c0 before increasing total.
  The residual goes to +0x530 via 0x4dc0cd0 and 0x4da6840. The hold
  increment and all three credits have separate carry exits using
  qtys/mod.rs line 835, diagnostic zero, and saturation to u64::MAX.

## Tracking each credit

Both direct calls at 0x5aefc87 and 0x5aefd47 enter the same FDE
0x1242a60, [0x3c003c0,0x3c007fd). At 0x3c003ed the tree length is
compared with 32. The small search at 0x3c004b4 precedes the test at
0x3c004be against 63. The tree search calls through r12 at 0x3c005fa
with length 20, keys at +0x110. After the call at 0x3c006c1, the
inner search at 0x3c006f5 compares a full word at +16 with stride
eight, with a missing key reaching 0x3c00759.

track.rs models the 32-byte field at ledger+0x590 as the repository's
L1Map of 20-byte keys to BTreeSet<u64>. This gives unique token IDs
per recipient, even for repeated credits. The observed operations support
that representation, without establishing the original aliases. A hit
on a 64-row ring stays small. A miss there promotes the map. A tree
with fewer than 32 rows converts back before entry lookup.

Plain entry in a standalone probe gave a 198-byte wrapper at 16 codegen
units. In a temporary copy of the MIT base source, forcing entry inline
recovers the lookup and both conversions. The combined crate builds
the caller and private tracker together. Two builds agree on all 1,085
object bytes and 13 RELA records. 1,037 bytes match raw and 1,033/1,033
match outside the 52 bytes of PLT32 and GOTPCREL fields. Placing those
fields at the observed destinations gives 1,085/1,085. Placement uses
the target addresses and does not reconstruct the linker. The CIE,
personality classification and six LSDA call sites agree. The object
CFA ends with four additional zero padding bytes.

The helper comparison in offline.log uses complete STT_FUNC and FDE
extents. Drop paths 0x39348a0 and 0x458b740 and search 0x45537a0
agree outside object relocations. Conversion 0x3dc5720 differs at 225
non-relocation bytes out of 680 total. The other conversion 0x3892850
is 428 vs 422, or_default 0x3f17ca0 is 337 vs 327 and insert_entry
0x370e120 is 242 vs 236. No helper is registered again. External
allocator and memcmp slots, unwind runtime and helper destinations
are placement evidence only.

## Debit implementation and comparison

split.rs is an independently authored Rust ABI probe. The six direct
callee adapters pass through to external contracts. They model call
boundaries only. Slot size, padding, row contents beyond accessed fields
and address validity are assumptions. The fixture uses three fixed rows
and a controlled metadata response. It never links any captured code.

Two rustc 1.95.0 builds yield identical 909-byte split bodies and
relocations. An initial build with direct external declarations and
Option::is_some_and produced 870 bytes. Local non-inlined adapters,
a combined sign test and Option::map_or recover the four initial direct
calls and much of the later layout. The target still uses an LEA and
two comparisons where the object combines carry and comparison flags.
The zero and negative fee arms share a branch destination in the build.
There are 24 object jumps versus 28 in the target. The CIE agrees,
neither FDE has an LSDA, and the CFA programs differ at one advance
(630 versus 657) plus four object padding bytes.

records.json pairs all 35 compiler RELA fields to observed target
operands, including 26 calls and nine location references. This checks
call order and encoding, not callee equivalence or independent placement.
Seven diagnostic ranges cover 181 paired instructions spanning 747 bytes
on each side. The checker compares instructions at their actual boundaries,
checks branch conditions with edges recorded separately, and checks external
operands against observed destinations. At source offsets 140 and 716
the mov/add pairs commute r15 and rbx. The checker requires those
specific operands on both sides. These ranges exclude different
control flow and scheduling. No masks, aligned-byte metric or partial
registration. All 919 target bytes stay unmatched. Data contents beyond
the listed locations and GOT slots, helpers, caller ownership, vtables
and whole-component identity remain open. Next test whether a separate
checked hold predicate preserves the target's two comparisons.

## Reproduce

Linux x86-64, repository root, rustc 1.95.0, Capstone 5.0.7, pyelftools
and RE-007-risk-margin-bin/check.py. The allocator uses the locked risk graph. Only synthetic
Rust tests run. Static analysis is limited to the listed extents and edges.

    p=research/work-items/RE-007-risk-spot-debit
    for i in a b; do
        cargo +1.95.0 build --manifest-path src/node115-risk-question-rmp/Cargo.toml --release --locked --offline -j5 --target-dir work/ob-deps-$i
    done
    objdump -d -Mintel --start-address=0x3c003c0 --stop-address=0x3c007fd artifacts/node/115/hl-node
    objdump -d -Mintel --start-address=0x5aefb10 --stop-address=0x5aefea7 artifacts/node/115/hl-node
    bash "$p/run.sh" >work/debit.log
    sed -n '/^node #115/,$p' "$p/offline.log" >work/debit.expected
    sed -n '/^node #115/,$p' work/debit.log | diff - work/debit.expected
    sha256sum -c "$p/MANIFEST.sha256"

offline.log preserves both object and target pairs. The tracker rejects
a one-bit mutation at every byte under placement, including all 52
relocation bytes, and rejects both one-byte shifts. Tests exercise
duplicates, keys differing in their last byte, inner tree splits,
maximum token and the two conversion thresholds. Each build tests layout, exact
capacity, wrap, hold above total, signed limits, absent address, payment
ordering and saturation. The static checker rejects changes to all 35
external fields, 28 branch targets and seven other instruction bytes,
and checks both one-byte shifts. The tests alone establish no target
behavior.
