# RE-012 #3921 Info API flat tier index

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base 0c22c1f5640ed9ab243be8ebb8ac48862401f6d2. The RE-001 perp
selector modeled successful unique keys in a bounded ring. This independently
authored MIT Rust helper resolves the underlying search including insertion
indices and tie behavior. Row names and payload type are inferred.

## Reproduce

From root run
`python3 research/work-items/RE-012-position-integer-115/tier-ring-search/check.py`
with assertions enabled. Compare stdout to offline.log. It pins versions,
inputs, ELF .text coordinates, full FDE and object bytes and comparison.
Direct rustc edition 2021 opt 0 and 3, std only, no lock change.
Only the independent driver runs. No target execution.

## Evidence

ELF VA 0x3c4322c calls 0x4556c50 with descriptor self+48 and borrowed
u32. AL bit zero set means miss. RDX indexes logical rows on success.
The callee reads length +24, capacity +0, head +16 and pointer +8.
When split, key equality at physical slot zero immediately returns
the first span length. Smaller queries search the first span, larger
ones search the second and add the first length. Each loop keeps the
rightmost unsigned key <= query with stride 72. ADC increments on a
strictly smaller final key. Empty returns Err(0). Duplicates are probes,
not a claim of reachable repeated metadata keys.

## Implementation and comparison

src/node115-position-integer/tier_search.rs uses VecDeque::binary_search_by.
Two optimized builds agree. Full [0x4556c50,0x4556d6b) vs symbol
position_tier_search is **extent-mismatch**, 283 vs 285. Controller
candidate for unmatched tracking only, shared std specialization.
Zero aligned credit. No masks, padding added or trimming. No calls,
external data or code relocations in the body. Object unwind relocation
retained separately. The graph check follows direct jumps and skips NOPs,
pairs conditional mnemonics with both ordered successors, requires raw
bytes elsewhere and visits 90/90 and 91/91 instructions including padding.
Target +0x41 reaches RET +0x105, source reaches RET +0x9d. Target +0xfc
jumps to the shared move and return, duplicated in Rust. The 89 paired
states include repeated tail matches. No inference of original compiler flags.

## Results and limitations

150552 comparisons at each level against linear scans including 1584
wrapped fixtures, sign boundary, split equalities and empty spans.
Seven one-bit corruptions rejected. No whole selector, malformed layout,
global initializer, ABI provenance, full component gate or ELF identity.
Next connect the successful row to the position range query.
