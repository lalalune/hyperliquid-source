# RE-006 #3915 · What does a successful trailing insertion publish?

Orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference ab47b2846f. Static ELF virtual addresses with exclusive ends.
The names below are interpretations. No captured program was run.

## Observations

| Caller | Full FDE | Policy at +0x253 | State byte | Rust symbol |
|---|---|---|---|---|
| 0x5568cf1 | 0x5919780..0x5919fbd | 0x5495680 | +0x170a | high |
| 0x5569271 | 0x5919fc0..0x591a7fd | 0x5495210 | +0xb9a | low |

Both direct calls are at +0x271 in their respective
[rest callers](../RE-006-node115-orderbook-perp-rest-match/README.md).
Offsets below refer to either insertion. See [records.json](records.json)
for the checked instructions, calls, ELF records and complete comparisons.

After the [guards](../RE-006-i3915-insert-gates/README.md), +0x279
saves 12 bytes at state +0x60. The old +0x38 word goes to the
[row builder](../RE-006-i3915-perp-rows/README.md) at +0x303
before being saved at stack +8. The saturating increment has already
been stored before the dex bounds check. The entry and default calls
at +0x345 and +0x352 use book +0xe8 and the user. The result plus
32, old word and 216-byte order copy reach 0x4dd7010 at +0x38d.

The first returned qword equal to 3 skips release at +0x39e. Otherwise
a low dword of 2 selects capacities at +0x38 and +0x60 in the return
area instead of +0x30 and +0x58. The first capacity is tested for zero
and scaled by eight. The second must be signed positive and is scaled
by 32. The three increments after +0x566 follow the two-map path in
[insert counters](../RE-006-i3915-insert-counters/README.md).

At +0x5d7 only a value of 1 at state +0 (dword) selects 0x421dc00.
RSI gets the byte in the table above, RDX and RCX get state +0x28
and +8, and R8 is zero. Other modes zero both 16-byte halves locally.
The following writes use stack +0x1c0 as the base of a 696-byte record.

| Record offset | Size | First append | Second append |
|---|---:|---|---|
| +0 | 8 | 3 | 3 |
| +8 | 168 | row from stack +0x480 | first word only, 0x8000000000000002 |
| +0xb0 | 8 | 0x8000000000000000 | no new store |
| +0xe8 | 12 | saved state bytes | no new store |
| +0xf4 | 20 | user from incoming R8 | no new store |
| +0x108 | 1 | 1 | no new store |
| +0x109 | 32 | helper result or zeros | no new store |
| +0x129 | 1 | 0 | no new store |

The two calls at +0x6cd and +0x71f use the same RELATIVE slot
0x64e5a28 pointing to 0x59630a0. Each is skipped when length differs
from capacity. The first path reloads capacity after growth. Both paths
load the data pointer after possible growth. The second reuses the first
pointer if capacity suffices. The copies through memcpy slot 0x64df508
at +0x6f1 and +0x740 precede the respective length updates at +0x6fb
and +0x74a. The caller writes the old ID at result +8 and word 0x1a2
at +0. No interpretation of unstored bytes follows from the full copies.

## Unwind evidence

The following pairs are call offset to landing pad offset, decoded from
the LSDA call-site tables. Each table uses ULEB128 entries.

| Phase | #115 | Rust |
|---|---|---|
| Account entry | 345 → 812 | 2a8 → 6b7 |
| Account default | 352 → 812 | 2b5 → 6b7 |
| Insert | 38d → 812 | 2f0 → 6b7 |
| Metadata | 5f8 → 7d5 | 4f8 → 6b7 |
| First growth | 6cd → 7bd | 5cc → 699 |
| Second growth | 71f → 7a5 | 617 → 681 |

All entries above are hexadecimal, action zero. On #115 R14B is one
before account entry and zero before insertion. The pad drops the row
via 0x5953470 and skips the order drop 0x5957f70 when the flag is zero.
Metadata failure uses a dedicated row cleanup. Rust uses R12B and
shares that cleanup. Both growth pads pass the scratch record to
[0x5947550](../RE-006-i3915-book-event-release/README.md).
Failure during these drops selects action one at +0x7b7 and +0x7cf.
The first record is already included in the published length on the
second growth path. This does not establish caller rollback behavior.

## Implementation and limits

[lib.rs](lib.rs) joins the checks, map mutations, returned-order release,
two pushes and reply in a single Rust function per layout. Stored and
Update are niche-layout hypotheses. Only the projected fields are
interpreted. The two enum tags are consistent with an optional replaced
value and a separate end marker in the nested
[journal](../RE-006-i3915-journal-tags/README.md). The private types,
other variants, metadata meaning, valid ID range and full defaults are
unknown. Policy, row construction and metadata are unresolved Rust
imports. Tests use synthetic implementations in [fixtures.rs](fixtures.rs).
The test for missing dex models the panic point with expect. The
capture materializes error 0x156 and calls different helpers.

The earlier guards measured 496 bytes. An initial joined build with
unmodified map dependencies, threshold 240 and plain order storage
produced 1464 bytes. With the shifted replacement and temporary inlining
choices below, threshold 80 gave 1692 bytes. At 185 both complete
STT_FUNC sections are 1769 bytes versus 2109 for each FDE. Only
120 bytes per body agree at the same offset. The different register
allocation, out-of-line Stored drop, panic and cleanup paths remain.
[raw.bin](raw.bin) concatenates high then low with 34 unresolved RELAs
each. No masking or placement. The two unequal extents are unmatched.
The CIE, FDE and LSDA records are retained for inspection. No exhaustive
symbol, vtable, helper, data, unwind or whole-ELF equivalence, registry
entry or gate change. Next resolve the returned type at 0x4dd7010 with
its owning lane and compare the inline release against the Stored drop.

## Reproduce

From the repository root on Linux x86-64 with the versions in
[offline.log](offline.log), run the following.

    p=research/work-items/RE-006-i3915-insert-journal
    mkdir -p work
    rustfmt +1.95.0 --edition 2024 --config skip_children=true --check "$p"/*.rs
    python3 -B "$p/verify.py" > work/insert-journal.log
    diff -u "$p/offline.log" work/insert-journal.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Initial recording used --write. [verify.py](verify.py) stages the
existing locked insert-counters crate in two fresh directories under
work/. It reuses the MIT allocator prefix and row layout from perp-rows,
the release types from book-event-release without the unused base import,
and src/node115-base/src/l1_map.rs. Temporary copies use insert-counters'
four IndexMap and hashbrown inline hints plus inline(always) for L1Map
get. The real dependencies and vendored inputs stay unchanged. These
are code generation experiments. The original build flags are unknown.
Each temporary trial uses these commands with two codegen units, ThinLTO
and release overflow checks from the existing manifest.

    cargo +1.95.0 test -j2 --locked --offline --lib --target-dir ..
    RUSTFLAGS=-Cllvm-args=-inline-threshold=185 cargo +1.95.0 rustc -j2 --locked --offline --lib --target-dir .. --release -- -Csave-temps -Crelocation-model=pie

Both builds must agree on raw code, RELA, frame and exception data.
Eleven host tests include 288 insertion cases per suite across two
layouts, three markets, four modes, four ID values and zero, one or two
spare slots. Other cases check a repeated saturated ID, missing dex,
rejections and offsets. For each layout and each side of the comparison
the verifier rejects 15 operand mutations, the other state layout,
a damaged LSDA header and a swapped growth-pad expectation.
