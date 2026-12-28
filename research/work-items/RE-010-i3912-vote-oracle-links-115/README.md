# RE-010 #3912 · Global vote ggg links perp assets to spot pairs

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 6faca4b4ad9. The selected action previously fell through to Unsupported.

## Evidence

Change types: non-ui

Proof of change: [trace.py](trace.py) follows the name at 0x5ff0d5 from
word 120 in the writer to the corresponding arms of all three vote
executors. Each copies the 32-byte map at vote +8 and calls one of the
[three matched exchange methods](../RE-004-node115-perp-spot-links-action/).
Each method supplies the first clearinghouse +0x148 to 0x38bbd70.
The merge and the oracle writer both use oracle +0x110. The writer
emits the key psro at 0x45a048. The expansion of that name is unknown.

[links.py](links.py) interprets the pinned instructions on synthetic
post-reader values with two existing links. [links.tsv](links.tsv)
records one row per case after requiring identical status and map on
all three layouts. The ring stays unchanged on refusal. Four in-memory
branch inversions independently change the observed outcomes. No node
process, keys, real accounts or network interaction are involved.

* The row bound is 10,000 and the perp name bound is 100 bytes (0x158).
  The perp lookup (0x68) precedes token syntax (0xfb) and lookup (0xfa).
* The first token with that name supplies an ordered list. In the fixture,
  X has pairs 2, 3, 0. Pair 2 has a nonzero quote. Both 3 and 0 qualify
  by quote, and 3 wins. No direct pair or nonzero classification of its
  base by 0x3c49e70 returns 0x195. An indexed outcome suffices even if
  the corresponding outcome record is absent.
* None removes a link. Repeated native keys exercise last-write behavior
  after selection. They do not establish admission of duplicate wire keys.

## Reproduction and limits

From the repository root, run the commands in [offline.log](offline.log).
The log includes the three traces, interpreter results, controls and
focused exchange tests. The Rust comparison encodes and decodes the 48
inputs in both container modes, then compares status, psro and retention
of pmpo and pmep. It also repeats the iii and ppp cases after sharing
validation and commit code. The token name callback now accepts repeated
lookups (FnMut). It must refer to the same ordered token rows. The
existing spot projection supplies the ordered pair lists and both indices.
An out-of-range stored pair index returns Unsupported in place of the
target's bounds panic. Missing main remains MissingMain.

The replay uses the existing interpreter's memory and comparison hooks.
Only status and the indicated state projection are compared. This does
not establish allocation behavior, error payloads, voting admission,
compiled executor equality or full component coverage. No new matched
window or milestone is claimed.
