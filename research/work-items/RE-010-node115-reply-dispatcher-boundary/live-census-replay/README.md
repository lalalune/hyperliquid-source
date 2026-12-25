# RE-010 #17906 · Reply dispatcher evidence at 0x36aec00

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The dispatcher FDE ends at 0x36aef61. This static validation changes
neither its boundaries nor the coverage registry.

The previous test supplied historical copies of 11 files that the
verifier checks against live hashes. The historical action-error README
describes an earlier boundary, so the test failed before checking the
current ELF. A shallow checkout skipped the entire check.

The verifier now receives the checkout root in both cases. The test
requires all three historical pin checks when Git contains the census
commit. Without that history it requires exactly zero such checks and
continues to verify all live inputs, registry counts and controls.
The census and imported evidence are unchanged.

Run `python3 -B -m unittest -v tests.test_re010_reply_dispatcher_boundary_115`
from the repository root. See [the offline log](checks.txt) for the
full-history and shallow results, the before-change failure, the ELF
bounds and negative controls. The 12 fixtures remain unexecuted.
