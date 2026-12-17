# RE-012 #3921 position numeric stores and scale identity

Info API, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d9bb0b177ac545e5c77280e26420aabd3a91d4c0. The previous integer
projection ended at quotient and remainder. Independent MIT
src/node115-position-integer/numeric.rs now joins the optional price,
raw mode and divisor with nine contiguous binary64 fields, reusing
the existing margin and ratio path. See ../margin and ../ratio for
the incoming calls, unsigned magnitude spills and saturation edges.

## Reproduce

From the repository root run
`python3 research/work-items/RE-012-position-integer-115/numeric/check.py`
and compare stdout with offline.log. Two replays agreed. The log records
versions, input hashes, fixture identity, ELF LOAD mappings, FDE,
GNU objdump -dw -Mintel slices in original VAs, data bytes and results.
Direct rustc --edition=2021 --extern with local sources and --emit=obj
for the data comparison. Also passed both tests with
`rustc --edition 2021 --test src/node115-position-integer/lib.rs -o /tmp/i3921test && /tmp/i3921test`.
Only newly compiled Rust ran.

## Evidence

Incoming RCX becomes R13. Position +0/+4 feed output +0x38/+0x3c.
Entry +0x30 below unsigned size magnitude clears the tag. Otherwise
0x2c7ffc1 or 0x2c8007c leaves the floor quotient in RAX. Asset byte
+0x1d at least seven takes 0x2c8061b only on this price path. Signed
conversion of the bounded quotient precedes division by table
0x5ed748[6-decimals]. Output tag and value come from stack +0x58/+0x88.
Absent payload has no guaranteed value.

At 0x2c80366 the reloaded byte indexes 0x5f1880 directly, with no
corresponding cutoff. MOVLPD preserves 0x451ce0's high 1e6 lane.
Thus +0x48 is signed size divided by the indexed scale, +0x50 unsigned
product magnitude divided by 1e6. The oracle reproduces UNPCKLPS,
SUBPD and high plus low using 0x451210 and 0x450170 for both unsigned
conversions. Adjustment +8 and signed PnL give +0x40 and +0x58.
After ratio +0x60 and margin +0x68 the three signed position words
+0x18/+0x20/+0x28 feed +0x70/+0x78/+0x80 in order. All these signed
money projections use conversion before division by 1e6.

## Results and limitations

12352/12352 observations agree at each of opt 0 and 3 including 3994
normal results, all byte indices on absent prices, high-bit magnitude,
narrow and wide division and diagnostic boundaries. Six compiled mutations
give 1888, 1770, 3994, 192, 3393 and 1494 differences. Assumes nearest-even,
stable validated asset metadata, successful scan and other helper returns.
The byte sweep tests the load domain without asserting all indices occur.

Data candidate for controller review only. At both levels the Rust object
contains a raw equal 2048-byte read-only section for [0x5f1880,0x5f2080)
with SHA-256 c52e69e38a80111925c9dceceeb51ea0820b66a8619b1dc946a63449dbd70e09.
VA equals file offset here. Its first 56 bytes also match the price slice
[0x5ed748,0x5ed780). No masks. A bit flip at index 25 fails both searches.
Sequential multiplication agrees throughout, whereas rounding each exact
power once differs at 195 indices. This bounds the observed accesses only.
No function identity, linked relocation closure, executable registration
or gate claimed. Next resolve the table constructor at 0x3c43150 and
its stack +0xd0 result for the tier projection.
