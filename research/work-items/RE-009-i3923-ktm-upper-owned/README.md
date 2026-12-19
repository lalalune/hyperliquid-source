# Upper owned ktm row writer

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The ktm field at 0x50bba10 calls 0x528e010 at 0x50bbb78.
The collector calls 0x5315f60 at 0x528e26e. Its call at 0x5316098
reaches 0x5a02f70. Check the immediate stores for v, m and b, the
map call at 0x52e64d0, the integer writer at 0x57cfd20, the bucket
helper at 0x5616e10 and eight reserve calls to 0x5963a10.
Only the final 930-byte writer counts.

Run `python3 research/work-items/RE-009-i3923-ktm-upper-owned/verify.py`
at the root with Capstone and Rust 1.95.0 including the Linux target.
Use --emit to regenerate. In a temporary copy of the
[owned harness](../RE-009-i3923-risk-oracle-ror-vmb-owned-115/),
use the [external map](../RE-009-i3923-risk-oracle-ror-vmb-115/probe/base_l1map/)
for v. Build locked and offline with serde 1.0.229. The earlier
0x2d214b0 control differs in the immediate and branch at +71 and +72.
This establishes a code generation match only.

886/930 raw, 886/886 fixed. Compare all eleven placements and flip
one bit per byte to check fixed-byte rejection and destination changes.

The same collector reaches the registered borrowed row at 0x528e3e0.
The lower owned row at 0x3672db0 matches the fixed bytes but has
eleven different destinations. Neither prior window receives credit.
