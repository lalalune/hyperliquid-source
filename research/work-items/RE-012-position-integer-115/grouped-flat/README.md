# RE-012 #3921 grouped position scan from a shared flat table

Info API, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base dcd6be2ec65bdf87a25ea5bd93deba606d9e0017. Independent
MIT src/node115-position-integer/grouped_scan.rs replaces separately
supplied candidate rows, adjustment and decimals for this continuation.

## Reproduce

From root run
`python3 research/work-items/RE-012-position-integer-115/grouped-flat/check.py`
and compare stdout to offline.log. The unused word warning is from
a deliberate mutation. Linux x86-64, edition 2021 rustc local rlibs
only. Tool versions, hashes, original ELF VAs and bytes, readelf -wf
and -rW, objdump -dw -Mintel excerpts and raw results are in the log.
Only newly built synthetic Rust runs. Cargo.lock unchanged.

## Evidence

At 0x2c80135 slot 0x64e7f28 enters [0x2f063f0,0x2f06b22).
The third output from 0x3c43150 via 0x2f0642b supplies both the
collector input and the descriptor at +16 passed to 0x38b54b0.
The flat branch at 0x2f06475 forms two spans of 40-byte rows.
For adjacent bounds and the final unbounded row see the existing
RE-001-node115-position-risk-candidate-scan collector evidence and
node115-risk-candidate-scan/rows.rs. The adjustment call at 0x2f065ed
gets unsigned absolute R9, including 2^63. The full leaf in offline.log
uses included upper tag 0 even for this endpoint. At 0x38b5592 the
last included row supplies a doubled byte divisor and unsigned offset.
Borrow returns zero after a diagnostic. Empty reaches 0x38b55e4
before any empty scan check. Zero scale stops before hardware DIV.
A successful adjustment is at most 2^62, ruling out the sign stop
for this path. The separate helper at 0x2f06639 remains an input.

For valid flat storage a successful adjustment proves a live row.
Collected tags 0/1 cannot trigger the tag-2 break. Nonzero position
size excludes 0x2f067d0. The index flag at 0x2f066d7 and group
mismatch at 0x2f06acf both feed the same 0x2f06798 branch to
0x2f069ab before the negative-word test. Group and Index are local
cause labels with group taking priority for simultaneous faults.
Scale byte +29 uses all 256 entries at 0x6426a0 (file offset equals VA).

## Implementation and comparison

The oracle linearly filters logical records before physical rotation
and uses target binary64 constants. Both builds agree on 20736/20736
including 1260 hits, signed minimum, duplicate seam keys, borrow,
empty, invalid assets and negative row words. Eight compiled mutations
differ, including 504 differences for exclusive upper selection.
No native execution, compiler byte comparison, masks, registry or gate.

## Results and limitations

Canonical head, sorted live keys, stable snapshot and normal diagnostics
are required. No allocation failures, tree variant or helper body
claimed. Next bind the grouped caller's raw position and repeated
metadata lookup to this same allocation and final response.
