# RE-006 #3915 · Which participant reaches the tag-8 journal query?

Orderbook. Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis on 2911f2cf6a, b5616af17c and 8eca1a963a. Addresses are ELF VAs with exclusive
ends. This packet projects the conversion arm of four complete FDEs.
It adds the selection and call order omitted by
[journal-tags](../RE-006-i3915-journal-tags/README.md).

## Observations

| Caller and call offset | Full flush FDE | State dex vector | Shared argument | Status flag |
|---|---|---|---|---|
| 0x54a7160 + 0x9ad | 0x593a7a0..0x593b2e3 | +0x7c0 | +0x7d8 | unused |
| 0x54a7c70 + 0x9ad | 0x593b2f0..0x593be33 | +0x1330 | +0x1348 | unused |
| 0x55c49c0 + 0x23b | 0x593be40..0x593cac6 | +0x1330 | +0x1348 | +0x170a |
| 0x55c46c0 + 0x23b | 0x593cad0..0x593d756 | +0x7c0 | +0x7d8 | +0xb9a |

The selector in journal-tags sends tag 8 to slot six. The two 696-byte
perp layouts enter +0x40b, the two 712-byte spot layouts +0x514. In the
table below offsets are from the beginning of the **copied fill** at
RSP+0x918 or RSP+0xb78. Names refer to the interpretation in
[stage.rs](stage.rs). Each key is copied with a 16-byte and a 4-byte load.

| Source | Perp | Spot |
|---|---|---|
| Fill bytes | 632 | 648 |
| First user, selected when side byte is zero | +0xf8 | +0x100 |
| Second user, selected otherwise | +0x218 | +0x228 |
| Index then price | +0x240, +0x248 | +0x250, +0x258 |
| Side byte relative to original payload after tag | +0x282 | +0x292 |
| Saved user on stack | +0xc0 | +0x110 |

Spot saves the user **before** the status call at +0x5b6. A zero
AL skips +0x5e8. Any nonzero AL reaches it, including both 1 and 2
from the [book status model](../RE-007-node115-risk-book-status/README.md).
This second call gets state +0x80, the flag byte, side, a pointer to the
copied fill, and the shared argument. Both paths load price at +0x5ee.
The later query reloads index at +0x891 and passes the saved user.
This sequence distinguishes which values have been saved across the
calls. It does not establish which fields the callees actually change.

| Operation | Perp offsets | Spot offsets | Resolved targets in the same order |
|---|---|---|---|
| Status and conditional adjustment | absent | 5b6, 5e8 | 0x3c0f670, 0x3c0e500 |
| First and second participant copies | 50d, 58d | 669, 6de | 0x50a8630 twice, 0x50a8b10 twice |
| Borrowed update | 6c0 | 7f3 | 0x44896f0, 0x3c10000 |
| Query | 771 | 8a6 | 0x448a370, 0x3c118e0 |
| Final fill call | 789 | 8c5 | 0x4487910, 0x3c0dea0 |

Offsets are hexadecimal. The zero price branches (+0x4a0 and +0x601)
skip both participant copies and the update. Otherwise **both** copies
precede a comparison of the first cloned word with 2. The equal edges
(+0x616 and +0x757) bypass only the update and converge with zero price.
The compared word belongs to the first participant regardless of the
user selection. Its value 2 is a branch control only. Valid inputs may
never produce it. Compare the separate
[clone analysis](../RE-010-i3919-exchange-side-clone/README.md)
on the other caller family.

The update receives a pair followed by price and index in reversed
order. The corresponding stores land at stack +0x330/+0x338 and
+0x4b0/+0x4b8. The query uses index from the original working fill.
Its two-word return survives the final fill call and follows the fill
in the output. Perp uses the checked dex element at stride 0x510.
Spot uses the state +0x80 view.

## Comparison and limits

The Rust projection compiles each arm separately with unresolved Rust
imports. Participant and state storage stand for observed offsets.
The borrowed update uses cloned participants and a copied suffix with
the first two words exchanged. In the object PSHUFD 0x4e performs the
exchange. The copy imports take individual participants directly and
omit the target iterator. Host tests substitute synthetic implementations.
They perturb the working index, price and user on adjustment, distinguish
the returned pair from a later fill mutation, and mark clones to verify
which record reaches the update. The test doubles do not predict helper
behavior. The Rust spot projection allows a side reload after adjustment
at +0x82 while the target retains the earlier byte. The model assumes
adjustment is restricted to the fill and cannot modify the adjacent side.

| Rust symbol | Rust size | Target size | Raw equal at common offsets | Target / object sites | Controls |
|---|---:|---:|---:|---:|---:|
| perp_low | 554 | 2883 | 40 | 34 / 28 | 67 |
| perp_high | 554 | 2883 | 40 | 34 / 28 | 67 |
| spot_high | 614 | 3206 | 51 | 38 / 29 | 74 |
| spot_low | 614 | 3206 | 50 | 38 / 29 | 74 |

[raw.bin](raw.bin) contains the four full symbols in this order.
[records.json](records.json) retains each target hash, incoming call,
table entry, sampled instructions, RELATIVE calls, ten object relocations
per symbol, all unequal common offsets and missing tail sizes. Each
control changes one checked instruction's final byte, substitutes the
wrong layout or changes one resolved destination. No mask, relocation
placement or registration. Four unmatched projections. No whole-function,
unwind, vtable, data, dependency or identity gate claim. The other
variants, iterator ownership and cleanup, full callee contracts and
valid marker domain remain open. The joined experiment below tests the ownership assumptions separately.

## Reproduce

Use the [recorded versions](offline.log) from the Linux x86-64 repository root.

    p=research/work-items/RE-006-i3915-flush-update
    mkdir -p work
    rustfmt +1.95.0 --edition 2024 --check "$p/stage.rs" "$p/tests.rs"
    python3 -B "$p/verify.py" >work/flush-update.log
    diff -u "$p/offline.log" work/flush-update.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Initial recording used --write. The verifier stages stage.rs and tests.rs
in two separate temporary directories under work/ and runs these commands.

    rustc +1.95.0 --edition 2024 --test stage.rs -o tests
    ./tests --test-threads=1
    rustc +1.95.0 --edition 2024 --crate-type rlib --emit=obj -Ccodegen-units=1 -Copt-level=3 -Coverflow-checks=yes -Crelocation-model=pie stage.rs

Only the independent tests execute. No Cargo dependencies. Both builds
must reproduce the raw functions and relocations. Each suite covers
layout and 144 paths over both layouts, sides 0/1/255, cloned markers
0/1/2, prices 0 and u64::MAX and spot statuses 0/1/2.

## Journal loop and unwind comparison

The second build joins the incoming and outgoing enums from journal-tags
to the tag-8 update. [side.rs](side.rs) moves the participant boundary to
the first word of each 288 or 296 byte side. Moving the flag and the
prefix inside the side preserves the release offsets, exposes the user
at +248 or +256 and makes the two sides contiguous. A 56-byte suffix
follows them. This is a layout inference. The test builds use a live
outer vector for every side, an active inner vector for odd identifiers
and tag 2 with uninitialized inner storage for even identifiers.

[flow.rs](flow.rs) takes the vector, converts each event and transfers the
output to a consumer. Each nonzero price uses a slice iterator and
array::from_fn to build a pair of owners. Each participant begins with a
two-value flag. This excludes the marker 2 after successful construction.
The joined build loses the target marker branch. The separate stage
build above retains that branch as an explicit control. The two checks
do not show whether the target can produce 2.

Both perp loops read the dex vector twice. They pass 0x156 to a drop
before conversion and again before consumption. The model uses indexed
access and an opaque discard import. The target uses unwrap diagnostics
and calls 0x44e0810. The consumer receives the address at state +0xb9b
in the low layout or +0x7c0 in the high layout. Perp passes the dex
element and spot passes the +0x90 view. Columns below give relative
landing pad offsets in hex, from the FDE or Rust symbol start. Each
listed call has action zero. The paired layouts agree within a venue.

| Call | Perp target | Perp object | Spot target | Spot object |
|---|---|---|---|---|
| Status and adjustment | absent | absent | b6d | 6f6 |
| First and second clone | 976 | 860 | b52 | 6dc |
| Borrowed update | 957 | 849 | b30 | 6c5 |
| Query and finish | 991 | 87a | b6d | 6f6 |
| Consumer | 9b6 | 8b6 | b8a | 70d |

The [earlier prefix evidence](../RE-006-i3915-book-event-release/prefix.log)
covers the two counts in R14. Here the checker follows the cleanup
instructions from both clone and update pads to the working fill.
The clone pad releases the initialized prefix. The update pad releases
the complete temporary. Both then release the working fill. Query and
finish unwind directly to the working fill release. On perp the target
uses stack +0xf0 for both prefix and temporary and +0x918 for the working
fill. Spot uses +0x260 and +0xb78. The objects have separate prefix and
temporary addresses. Only these local paths are followed. Double panic,
all other variants and the full caller cleanup graphs remain open.

| Function or helper | Target bytes | Rust bytes | Raw equal at common offsets | RELAs |
|---|---:|---:|---:|---:|
| 0x593a7a0, 0x593b2f0 each | 2883 | 2550 | 239 | 44 |
| 0x593be40 | 3206 | 1837 | 136 | 21 |
| 0x593cad0 | 3206 | 1837 | 135 | 21 |
| 0x5945b10, 0x5947070 each | 140 | 140 | 128 | 4 |
| 0x594c310, 0x594d4d0 each | 194 | 194 | 174 | 6 |
| 0x5b10200, 0x5b12af0 each | 153 | 105 | 10 | 1 |

Only the equal-length helpers are placed. All their differing bytes lie
inside four-byte PLT32 or GOTPCREL fields. The target-assisted addresses
are slot 0x64df4a0 for sized release, 0x64df4c0 for panic during cleanup,
0x63f0a50 for unwind resume and 0x5947550 or 0x5948db0 for incoming
record drop. Using S + A - P or the analogous slot displacement gives
668 equal bytes across four already measured helper bodies. No duplicate
credit. Each fill has a 24-byte CIE and 32-byte FDE with no LSDA.
Each owning iterator has a 32-byte CIE, 84-byte FDE and 28-byte LSDA.
All four helper frames match after binding the CIE back-reference and
initial PC and, for the iterators, the LSDA and personality slot
0x64efa28. All bytes including lengths and padding are compared.
The checker shifts each of the 20 code destinations and 14 frame
addresses by four in isolation and requires rejection. Shared CIE
records are checked per helper without adding coverage.
This does not establish the functions behind the slots or that
the incoming drop builds in this object are equivalent. The two guard
bodies and four loops remain unmatched, with no masking or registration.
The first signed-capacity check of the guard remains a lead for reducing
the gap to the explicit sentinel checks in the captured slice releases.

[Joined records](joined.json) contain the raw comparison positions,
relocations, bound addresses, selected LSDA bytes and cleanup traces.
[joined.bin](joined.bin) stores the original Rust object bodies at the
recorded offsets. [joined.log](joined.log) covers two builds per venue,
28 calls and 56 controls changing a decoded landing pad. Each host suite
runs [paths.rs](paths.rs) on both layouts, with a second live event
still queued. It injects panics at each clone, update, query, finish and
consumer, plus status and adjustment on spot. It checks failure identity,
empty journal and destruction order including the queued event. These
fixtures test the model only. The working fill and cloned buffers have
distinct ownership. No captured code executes.

From the same repository root, after replaying verify.py, run

    rustfmt +1.95.0 --edition 2024 --check "$p"/{side,flow,paths}.rs
    python3 -B "$p/join.py" >work/flush-joined.log
    diff -u "$p/joined.log" work/flush-joined.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

[join.py](join.py) pins the MIT source inputs for the allocator,
payloads and enums and composes batch.rs in two temporary directories
per venue. Initial recording used --write. For each venue in perp and
spot the commands in each build directory are

    rustc +1.95.0 --edition=2024 --cfg "$venue" --test test.rs -o tests
    ./tests --test-threads=1
    rustc +1.95.0 --edition=2024 --cfg "$venue" -Copt-level=3 -Coverflow-checks=yes -Crelocation-model=pie --crate-type=rlib --emit=obj -Ccodegen-units=1 batch.rs

## Recovering the pair check in the loop

The third experiment changes only the construction of the update
in flow.rs. Snap the scalar fields after adjustment, form an optional
tuple of both sides, price, index and the remaining 37 bytes, then
destructure it into a borrowed Inline. The zero-price case constructs
None. Both leading flags still have only two valid values. No explicit
comparison to 2 appears in this Rust branch. In contrast with the
direct construction above, the optimized object saves the first
participant word, sets the copy length to the pair size minus eight,
compares the saved word to 2 and restores the word and remaining bytes
on the update edge. Both equality and zero price bypass the update.
This reproduces the check even with a field that cannot hold 2 on a
successful clone. The check alone is insufficient evidence of a third
business state. It does not identify the source type or prove marker
reachability in #115.

| Layout | Price jump, compare, equal jump, join in node | Same offsets in Rust | Rust bytes | Raw equal at common offsets | RELAs |
|---|---|---|---:|---:|---:|
| Perp low | 4a0,60a,616,75e | 45d,5ae,5b2,6e3 | 2665 | 238 | 40 |
| Perp high | 4a0,60a,616,75e | 45d,5ae,5b2,6e3 | 2665 | 239 | 40 |
| Spot high | 601,74a,757,891 | 37b,496,4ac,5cf | 1957 | 149 | 21 |
| Spot low | 601,74a,757,891 | 37b,496,4ac,5cf | 1957 | 149 | 21 |

Offsets are hex. The prefix and update now share a buffer in both
objects, at +0xf0 for perp and +0x130 for spot. The working fill is
at +0x918 or +0x6a0. Only the perp stack offsets agree with the node.
The object landing pads for clone, update, query and consumer become
8d0, 8b9, 8ea, 927 and 754, 73d, 76e, 785 respectively. The status
and adjustment calls on spot use 76e. All 28 routes and the same helper
comparisons replay. The additional 48 controls flip one byte in each
of six instructions per body on each side of the comparison. They
cover both branches, head load, marker compare, restore and RSI setup.
The length checks count one call in each region with EDX set to 568 or
584. They do not establish all copy operands. The four loops still
have unequal extents and no registration.

[Raw objects](optional.bin), [records](optional.json) and
[log](optional.log) use the same order and checks as the direct build.
Reproduce with the additional --cfg optional on both rustc commands
above, driven by

    python3 -B "$p/join.py" --optional >work/flush-optional.log
    diff -u "$p/optional.log" work/flush-optional.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Next trace the spot reconstruction's shorter conversion paths for the
non-fill variants against the dispatch table.
