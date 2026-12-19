# RE-006 #3915 · Which limit wins when several insertion checks fail?

Orderbook · static Linux x86-64 node #115 · artifacts/node/115/hl-node
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference d99a5fc8e4. ELF VAs with exclusive ends. Partial comparison only.

## Observations

| Call site | Complete insertion FDE | Counts | Limit | Total | Check at +0x253 |
|---|---|---|---|---|---|
| 0x5568cf1 | 0x5919780..0x5919fbd | +0x15a8 | +0x15d0 | +0x15d8 | 0x5495680 |
| 0x5569271 | 0x5919fc0..0x591a7fd | +0xa38 | +0xa60 | +0xa68 | 0x5495210 |

Both [rest callers](../RE-006-node115-orderbook-perp-rest-match/README.md)
use +0x271. Each insertion has 434 instructions. Offsets below refer
to either insertion. The map and total are the secondary fields in
[insert counters](../RE-006-i3915-insert-counters/README.md).
The total is read before lookup. Its rejection branch follows lookup.

| Test | Rejecting case | Result word |
|---|---|---|
| +0x1b, +0x22 | book +0x110 differs from RDX | 0x67 at +0x141 |
| +0x1d7, +0x1db | hit with unsigned count above 9 | 0xe0 at +0x1e2 |
| +0x1ff, +0x204 | unsigned total at least the limit | 0xdf at +0x4ba |
| +0x26b, +0x273 | helper first word differs from 0x800000000000001b | 0xc8 at +0x50e |

The tree traversal reads keys at node +0x60, length at +0x13e and
child links at +0x140. Equality reaches +0x1d7. The ring path calls
0x57f3e50, checks the returned index against length, adds the head,
wraps at capacity and reads at stride 32 plus 24. Empty tree, exhausted
tree, ring miss, out-of-bounds index and counts through nine all reach
+0x1fa. Equality of total and limit rejects even when both are zero.

At +0x20a..+0x253 the caller builds a selector at stack +0x80 with
byte 2, the 20 bytes from R8, then the byte from order +0xa0. On the
0xc8 path the helper's 32 bytes become result +8..+40. The saved market
goes through +0x4d2 and +0x4e9 before the dword store at result +4.
Through 9,999 the code equals the market. From 10,000 through 99,899,999
it adds 100,000 at +0x766. Larger values give 0xffffffff. The
largest translated code is 99,999,999.
The equality path at +0x26b instead proceeds toward the counter and
[perp row](../RE-006-i3915-perp-rows/README.md) call at +0x303.

## Interpretation and limits

[gates.rs](gates.rs) models these fields as a market, user counters,
a global cap and a prepared response. The boolean indicates whether
to continue the insertion. It omits the helper itself and does not
model result padding, order cleanup, mutation, journal writes or
unwind. The names and meaning of the helper policy remain inferred.
No claim about malformed storage or arbitrary helper output is intended.

At LLVM inline threshold 120 the 183-byte wide projection called get
out of line. Threshold 240 inlines the hybrid lookup in both layouts.
The compiled ring search and memcmp retain two unresolved relocations.
[records.json](records.json) checks 72 selected instructions per target
and 42 per projection, including different register allocation and
equivalent exclusive versus inclusive asset bounds. It records all
unequal same-offset positions in the common prefix. [raw.bin](raw.bin)
concatenates the two 496-byte Rust sections in table order. Only 20
and 22 bytes agree at the same offsets respectively, with 1,613 more
target bytes each. No masks, placement, registration or gate change.

## Reproduction

Run from the repository root on Linux x86-64 with the versions in
[offline.log](offline.log).

    p=research/work-items/RE-006-i3915-insert-gates
    mkdir -p work
    rustfmt +1.95.0 --edition 2024 --config skip_children=true --check "$p/gates.rs"
    python3 "$p/verify.py" >work/insert-gates.log
    diff -u "$p/offline.log" work/insert-gates.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Initial recording used --write. Each fresh directory under work/
gets gates.rs and the pinned src/node115-base/src/l1_map.rs.

    rustc +1.95.0 --edition 2024 --test gates.rs -o tests
    ./tests --test-threads=1
    rustc +1.95.0 --edition 2024 --crate-type rlib -Ccodegen-units=16 -Copt-level=3 -Coverflow-checks=yes -Crelocation-model=pie -Csave-temps -Cllvm-args=-inline-threshold=240 gates.rs

Only the independent host tests run. Two builds agree on both sections
and RELA. Each suite includes 4,320 synthetic cases across both layouts,
wrapped rings and trees, last-byte key differences, absent counts,
overlapping rejections, asset cutoffs, u64 maxima and three adjacent
helper values. For each layout the verifier rejects seven changed target
operands in memory, seven changed object operands and the other layout.
Next bind the two helper responses and follow the two 696-byte journal
appends at +0x6f1 and +0x740.
