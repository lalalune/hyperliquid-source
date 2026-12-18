# RE-005 #3912 · Owned MessagePack TwapOrderAction at 0x28bd1a0

Component action-wire. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Build and replay base af2f3f58c4. Can the nested serializer
reproduce all four named-field branches without masking code?

## Evidence

All addresses are ELF VAs. At 0x2bcbbf0+29 the dispatcher references
0x6095dc. Signed table slot 36 selects 0x2bcc49f. The 106-byte arm
skips eight bytes and sets up Action, TwapOrder, type and twapOrder
before calling 0x28bd1a0 at 0x2bcc504. Both arm blocks and the five
object displacement fields are in [comparison.json](comparison.json).
The same arm offset and all 86 fixed bytes agree. The caller as a whole
is 10614 bytes in the build versus 10613 in the node.

The child FDE spans [0x28bd1a0, 0x28bd77b). The first word at RSI
compared with 2^63+1 selects the field count. The absent case skips
the details call at 0x28bd570. After the outer twap key, the inner
header byte is 0x86 or 0x96. Checks at 0x28bd2e8, 0x28bd3ac, 0x28bd3ef
and 0x28bd441 compare byte [r15+27] with one and jump on inequality.
These gate the a, s, r and m keys. The b branch at 0x28bd33d tests
against zero. The last key t goes to 0x29410e0. The mode byte and
details interpretation follow the rmp-serde config and the prior
[delayed writer](../RE-005-node115-delayed-action-wire/twap-order-details/).

## Implementation and comparison

[build.sh](build.sh) starts from the project's MIT Rust serializer
df04e8870df62d254a1da12af7b7d145749e8f97. It inlines conversion into
TwapWireSerde, emits minutes as a scalar, and shares an outlined borrowed bool
field writer between t and isMarket in the twap_order module. It uses
18 codegen units and ThinLTO with the locked RE-010 harness. These
choices give a compilation witness. Original module layout, annotations
and codegen settings remain inferred.

With forced inlining of TwapWireSerde::serialize, the same 1499 bytes
of extent give 1369 raw and 1367/1375 fixed matches. All four tests
become cmp 0 and je. Changing just that annotation to an inline hint
gives **1377/1499 raw and 1375/1375 fixed** in two independent builds.
One relocation-qualified window, zero raw-equal, no twin or helper
credit. Only the object's five PC32, 24 PLT32 and two GOTPCREL fields
of four bytes with addend -4 are excluded from fixed-byte comparison.
Object lookup uses the full names. The report drops build-dependent
.llvm suffixes, and the RE-010 registry also shortens Rust hashes.
The [compiled bytes](bodies.bin) are unchanged.

[check.py](check.py) follows the four literal displacements for s, r,
m and t plus TwapOrderAction. It compares complete FDE bodies, CIE,
CFI and LSDA for the writer and nine helper FDEs. The direct matches
are write_uint 0x25e9f10, Marker 0x25eab50, write_str 0x25e8bf0,
serialize_bool 0x226a340, reserve 0x231e050, the final Boolean writer
0x29410e0 and details 0x292bc40. The checker follows the last two
levels through finish_grow 0x231dc90 and trigger 0x292c3c0. The writer
has 36 LSDA bytes. All ten CFI padding deltas are zero. The checker
verifies the PLT32 edge names and destinations, memcpy and _Unwind_Resume
dynamic entries and six relative GOT relocations, including both calls
through 0x64df4a0 to 0x635de30. The allocator and error bodies remain
open. There is no vtable operand in the writer.

The first experiment with 14 units and a by-value flag produced a
151-byte flag helper and a 127-byte reserve. Borrowing the flag restored
the 152-byte helper. At 18 units reserve also matched. Keeping the
vendor newtype method outlined left details at 610 bytes. Allowing its
normal inlining recovered both details and trigger in the same build
as the outer writer. These two helpers have a [prior independent
comparison](../RE-005-i3912-action-wire-rebuild-twap-call-closure/).

## Reproduce

From repository root with git history and cached locked dependencies,
Rust 1.95.0, Python 3.12 and pyelftools 0.33, use new directories.

```sh
p=research/work-items/RE-005-i3912-twap-order-owned
for n in c d; do
  bash "$p/build.sh" "work/tw23e$n"
  python3 "$p/check.py" --objects "work/tw23e$n"
done
python3 "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) uses two independent dependency caches from
[priced-template](../RE-005-i3912-priced-template/) via the optional
second argument. The controls reject the forced-inline body, shifted
arm, wrong key case, truncation, and changes to the branch immediate,
first byte and call opcodes. No captured or rebuilt program was run.

## Remaining gaps

The harness gives different extents for serialize_struct 238 vs 213
at 0x26100c0 and decimal 565 vs 915 at 0x41c57f0. Next determine which
inlining context removes the two extra write_str error checks in the
struct header. Full caller, linked data placement, helper closure and
component identity remain open. No gate change.
