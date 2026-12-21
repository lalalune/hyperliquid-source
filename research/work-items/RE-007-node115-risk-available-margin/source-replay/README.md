# RE-007 · #3916 · Available-margin source replay

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static only. At 53a721570988a82b80ad675a51052656de9ecd7e, five packet
tests failed on clearinghouse digests or the regenerated report. The same
files are present at 467c448364caed6c41c5477f76e71466a83b009b.

The six original inputs can be recovered from Git revision
6e5925fab075774d2abfa75ba6054578961947c9. Its margin_resolver.rs
(blob 2dfefd945bffe49dccb5de1ca6bcc1322cefd1c8) predates the owned
module at lines 192–194 of the current file. Its margin_tiers.rs
(blob d60ce8f7b94af36636621cb60655c2368419bea4) predates the reverse
iterator and tier lookup at lines 46–55 and 66–79. Only those insertions
changed these files. The verifier authenticates the complete live files
before removing the insertions in memory, then verifies every original
digest before compiling the six original inputs in a temporary tree.

Both the six-file and pre-#12995 seven-file builds reproduce all 4,936 bytes of
bodies.bin twice. The original report must reproduce byte for byte.
The separate pre-#12995 report includes margin_owned.rs and is pinned by
SHA-256 ebcf0da316501153fcf52b9890faf605dfe86c168b3ffc90c4a5fbe0ad8ed704.
The complete change from records.json is in current.diff.

In three compiler folds, six PC32 relocations refer to differently
numbered anonymous data. Following each 24-byte Location record's
absolute relocation in the Rust 1.95.0 objects gives the same
alloc/src/collections/btree/navigate.rs file and positions 534:47 and
161:36 in each build. The log preserves the actual symbols. Both reports
keep the packet's existing numeric LLVM suffix convention.

At 0x3beb700 the historical result remains 568/570 outside relocations.
Offsets 45 and 294 still differ. The other three extents still mismatch.
All four registered windows have separate successor evidence. This replay
does not change their owners or give any byte or gate credit.

## Replaying the mode change

[PR #12995](https://github.com/lalalune/hyperliquid-source/pull/12995)
changed two predicates in `am.rs`. Only mode 1 is isolated. At
`d3ea846cbeeffb2df87e6ac8d4ef5f9465ac28de` this prevented the verifier
from recovering its historical inputs. The verifier now checks the entire
current file, reverses the two predicates in memory for the two older builds,
and checks the result against the original source hash. It also builds the
unchanged current checkout twice and checks its full report and body digest.

| Target VA | Function | Original bytes | Current bytes | Comparison between builds |
| --- | --- | ---: | ---: | --- |
| 0x3beb700 | available_margin | 626 | 626 | Equal |
| 0x3beb980 | cross_summary | 1,479 | 1,479 | Different |
| 0x3beb390 | margin_deficits | 1,384 | 1,386 | Different |
| 0x3bebd70 | initial_shortfall | 1,447 | 1,447 | Equal |

The [offline log](mode-change.log) retains the failing run, checks, compiler
and per-function hashes. Applying [current.diff](current.diff) to a copy of
records.json produces the pre-#12995 report. Applying
[mode-change.diff](mode-change.diff) to that result gives the current report,
including the two-byte shift of the final function. The target digests and
the original reports are unchanged. These comparisons alone do not establish
which mode values occur in live state.

Run from the root with rustc 1.95.0 and binutils available offline.

~~~sh
python3 -B research/work-items/RE-007-node115-risk-available-margin/verify.py --rebuild
python3 -B -m unittest discover -s tests -p 'test_risk_available_margin_115.py' -v
~~~
