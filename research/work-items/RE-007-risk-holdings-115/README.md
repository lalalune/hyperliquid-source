# RE-007 #3916 · Isolated balance debit and two-pass position merge

The target is Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

This packet follows two calls into the position collection. Names such as
balance, asset and count describe inferred roles. No captured binary runs.

| Call site in enclosing FDE | Complete callee range, end exclusive | Instructions | Raw object equal | Outside RELA fields |
| --- | --- | ---: | ---: | ---: |
| 0x446fcd7 in 0x446c200 | 0x4204b80 to 0x4204efa | 197 | 832 / 890 | 826 / 826 |
| 0x3bec188 in 0x3bec100 | 0x4205f50 to 0x42065c8 | 362 | 1,582 / 1,656 | 1,576 / 1,576 |

## Reproduce

Run from the repository root on Linux x86-64. Use the materialized target,
the vendored crates and cached locked Cargo dependencies. The recorded
versions are in `offline.log`.

```sh
p=research/work-items/RE-007-risk-holdings-115
mkdir -p work
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/prove.py" >work/holdings.log
```

The verifier rebuilds and compares the saved files. Its explicit `--write`
mode regenerates the three binary files and JSON. Capture stdout separately
to refresh the log. `HOLDINGS_CACHE` can point to a dedicated Cargo cache
for the two target directories, otherwise both are temporary.

`assemble.py` uses the [netting graph](../RE-007-risk-netting-115/).
The [writer build](../RE-007-risk-writer-115/build.py) supplies the locked
offline dependency commands for `src/node115-risk-leverage-update` and
`src/node115-overflow-event`. Each primary symbol is rebuilt twice with
rustc 1.95.0, edition 2024, optimization, overflow checks and 16 codegen
units. Only the debit uses LLVM GVN hoisting at depth four. Module context
and the generic insert and remove wrappers have no new address claims.

## Isolated balance

In `debit.rs` the key lookup precedes the mode check. A missing asset can
fail before a row is inserted. A cross default can instead be inserted and
then rejected. A four-byte mode of 257 fails even though the low byte is
one. For mode one the amount is subtracted from the signed balance at
position +8. Overflow reports K0 through slot `0x64e4ea8` with Location
`0x6483e50` and saturates. The balance store at `0x4204df0` precedes the
resize call. On an existing row both resize sizes come from the same
unchanged position. The absolute conversion of `i64::MIN` can still panic
when totals are present. The new balance survives that failure.

`debit_cases.py` interprets 13 target FDEs. It follows the actual entry,
lookup, default leverage, insertion, resize and empty notification paths.
The built-in zero table starts in an initialized state. Reporter and
failure callbacks check their argument roles. In 196 signed cases, 40
report an overflow, 49 fail during resize, and 10 do both in that order.
The Rust driver checks the resulting balance, report presence, neighboring
positions and counters against the interpreter. The target also sees
four rejected tags and 12 vacant combinations. Four instruction edits
discriminate a one-byte check, opposite arithmetic, a reversed overflow
branch and the wrong source offset. Separate Rust tests span sizes
0, 63, 64 and 65, 196 signed pairs, invalid metadata, post-insertion
rejection and a populated notification sink. Two compiled changes to
mode width and overflow handling fail the tests.

## Collection merge

`combine.rs` clones the destination rows for traversal. For each matching
key it removes the source row, calls the [pair merge](../RE-007-risk-merge-115/)
at `0x4206208`, replaces the destination row, then adjusts the count
on zero transitions. It consumes the remaining source rows in a second
pass. Their prior size for counting is zero. `size.rs` saturates increments
and never decrements below zero. `pair.rs` rechecks the six overflow
sites against the independently placed 604-byte symbol.

`merge_cases.py` follows nine FDEs through deque clone, search, removal,
shifts, arithmetic and insertion. The 384 synthetic cases reach the pair
merge 300 times. They include empty and wrapped rings, signed extrema,
overlap, both flags and counts of 0, 1 and `u64::MAX`. Allocation, release,
copying and overflow recording have explicit boundaries. The Rust fixture
checks the active count and every field of each returned 72-byte pair in
key order. The cases leave spare capacity. Ring head and capacity may differ
between models and are checked only where required by each representation.

`merge_fixture.rs` additionally runs 11,616 cases on deques and trees
through 257 rows against the logical implementation in
`src/node115-position-transition/src/{book,collection,merge}.rs`. These
include shrinking, promotion, overlap and disjoint keys. The printed
saturation counters come from that logical reference. Removing either
count transition from the Rust build fails a fixture.

## Byte and unwind evidence

`body.bin` concatenates the original symbols and `records.json` keeps
the ordered uses of 16 and 20 compiler fields. The verifier decodes the
corresponding target instructions, checks call and data roles, and tests
each displacement, addend and individual byte. Four debit Location sites
have matching tokens and different source coordinates. The merge checks
the library path and coordinates, destructor targets, allocation slots
and the `_Unwind_Resume` import at `0x64ee178`. Secondary clones, table
insertion, resize and other helpers still have differences. The primary
code records retain their relocation fields.

`frames.bin` has the 80-byte FDE at `0xe890f0` and the 84-byte FDE at
`0x12971bc`. The compiler records match after resolving the backlink,
code displacement and, for the second record, the exception table pointer.
The personality slot `0x64efa28` leads to the 1,439-byte Rust routine at
`0x5cad7b0` with its digest checked before symbol comparison.
`exceptions.bin` is the unchanged 60-byte compiler table at `0x332558`.
The reduced map-only build retains the qualifying code and has four
extra zero bytes in its frame. Its original code and differing frame
program remain in the log and records.

The interpreter does not exercise full tree growth, allocation failure,
exception unwinding itself or the outer transactions. These comparisons
leave the component identity gate open.
