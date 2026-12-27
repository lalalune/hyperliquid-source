# Exchange vote insertion at 0x28b02b0 (#3914)

The #115 FDE ends at 0x28b1aa9 (6,137 bytes). The Rust function is
6,201 bytes. This is an extent mismatch with no caller byte credit.
The node and object have 30 and 29 LSDA site records respectively.

## Reproduce

From the repository root with the pinned node materialized and the test
dependencies installed, run this file's sibling `python3 verify.py` by path.
Add `--rebuild` on x86_64 Linux with Rust 1.95.0 to repeat two clean
ordered builds, one action control and one inlining control. Cargo is offline. The verifier reads
the capture and object files as data and never runs the resulting programs.

The Rust inputs are the sibling global-vote-add-5378220 harness and
node115-alt-vote-ordering action definitions. See build.py for the exact
substitutions. Return the entire winner by value, put the key before the
digest in the inner call, project rows before counting and combine the two
filters. Inline count and the saturating sum. The control keeps the original
action definitions. Both produce identical **unrelocated caller bytes**.

| Helper | Node and ordered bytes | Original types |
| --- | ---: | ---: |
| Clone 0x2936420 | 4647 | 4675 |
| PartialEq 0x2937a80 | 2691 | 2685 |
| Ord 0x1d68ec0 | 3504 | 3512 |

Of 23 non-PLT direct helpers, 19 including these three agree over the entire
extent outside the object's four-byte PC32, PLT32 and GOTPCREL fields.
The verifier checks zero placeholders and reports differences over the
common prefix separately from length. This does not establish relocation
targets, jump tables, unwind equivalence or runtime semantics.

In records.json each call row gives node offset and form, object offset
and form, node destination (slot for indirect calls), and object symbol.
Pairing by instruction order gives 65 calls and 32 distinct destinations
with consistent repeated pairs. The memcpy slot is sometimes loaded into
r12 or r15. The verifier tracks preceding loads and register writes in
linear order only. This is a structural comparison, not a control-flow
proof. The four caller PC32 data references remain unplaced.

The roster and quorum implementation is a stand-in. Among the mismatches
are the digest insert at 0x2dc4330 (1,002 vs 996) and two iterator jumps. No gate changes or dependency promotions are proposed.

The map combines the row access helper from RE-001-node115-alt-l1map-insert
with the vacant insertion from RE-001-node115-foundation-l1map-insert-inlined.
Removing the inline hint on iterator next follows the round-insert probe.
Together these changes reproduce the address insert (0x2dc6e60, 998 bytes)
and set collector (0x23495e0, 834 bytes) in the tracker build. Both have
prior evidence. Neither counts as a new window.

## Search comparator

Following RE-010-i3919-exchange-vote-search, pass the query first but
compare the stored key against it. The wrapper is kept out of line for
proposal lookups. This keeps the tree ordering and the two other signer
maps unchanged. The caller uses 0x24c7fa0 twice. Entry at 0x2dbb700
calls the same search at +0x2d. Both Rust searches produce identical
objects for the function body and its five comparator relocations.
All five node calls lead to 0x24a8b30. The ordered comparator matches
3,696 bytes outside 40 fields. The original types produce 3,722 bytes,
despite matching the surrounding search. This nested comparator is
separate from the 23 direct helpers. No relocation placement is claimed.

## Quorum boundary

The 561-byte body at 0x28a9b70 agrees outside ten fields. Its two
rules use different call forms. The first calls 0x36c7f70 directly.
The second calls through slot 0x64e0160, which points to 0x14cf1d0.
The local predicate is adapted from RE-008-node115-vote-quorum-variants
and kept externally visible to preserve the argument list. Projecting
each side through a generic key_set follows the round insertion probe.
The predicates are build stand-ins only. In particular the assertion
and count threshold in sets_has_quorum are not recovered voting rules.

## Optional validator action cleanup

The unmodified inlining policy gives 759 bytes for the outer drop at
0x29329b0. Keeping the validator drop out of line with the Rust 1.95.0
LLVM force-attribute option produces the missing tag test at +0x212.
The node compares the word at +8 to 0x8000000000000014 and skips the
drop on equality. The tail jump at +0x231 reaches 0x2933720.

The outer 779 bytes and inner 82 bytes agree outside 32 and three
relocation fields respectively. The verifier checks that the caller,
unwind sites and other 22 direct helpers are unchanged. The control
first obtains the crate identifier from the compiled outer drop symbol.
This is a controlled compiler experiment. It does not establish the
original build flags, jump table contents or a new coverage window.

## Map defaults

The default path borrows the occupied slot with get_mut and expect, as in
the original harness. A vacant slot initializes its value once and returns
the occupied entry from either the ring or tree insertion. The separate
map insert operation retains the indexed access used for the address set.

This reproduces the 415-byte support default at 0x2421da0 outside seven
fields, consistent with RE-001-i3906-a-vote-support. The verifier checks
both memcpy calls, the ring and tree destinations, and the expect_failed
slot. It does not claim new coverage for the already registered helper.
The outer default at 0x2422a40 is 298 bytes against 294 and still differs.
