# RE-009 #3923 · ABCI voter storage transitions on admitted writes

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 62fe561a8b1b088ce04d158294d1f1ec537c891a. Component abci.

## Evidence

Change types: non-ui
Test results: From repository root run
`bash research/work-items/RE-017-node115-digest-vote-admission/voter-storage-transitions/check.sh`.
Also replay `python3 -B research/work-items/RE-017-node115-digest-vote-admission/flat-voter-search/verify.py`
to check both search bodies after integration. Both still match after placement.
Runtime logs: offline.log records the two complete insertion FDEs with bytes,
conversion call witnesses, versions, locked offline debug and release tests
and Clippy. Checkout prefixes and trailing whitespace removed. Only Rust
reconstruction and synthetic data execute. Unchanged dependency-free lock.
Proof of change: earlier physical updates needed a preselected representation
and an existing key. New support.rs SupportMap::insert handles a vacant key,
preserves all other rows, and returns the displaced payload on replacement.
The logical adapter calls the previously matched locate20 and locate32.

## Static observations

The enclosing FDEs start at ELF VAs 0x2dc0820 and 0x2dc0df0, called from
0x28b410e and 0x28b415d as recorded in flat-support-replacement. Unless
otherwise indicated, the following pairs refer to short and long keys.

* At 0x2dc084d / 0x2dc0e1d NEG overflows for exactly the tree sentinel
  1<<63. SETO combines with unsigned length below 32 from map+24.
  When both hold, calls to 0x2369800 / 0x234e800 consume iterator state.
  Their loops call 0x2448aa0 / 0x24444f0 and advance 96 / 104 bytes.
  The resulting flat header has head zero. Otherwise a retained sentinel
  branches straight to the tree path at 0x2dc0b92 / 0x2dc1162.
* The flat searches return a nonzero tag on a miss. At 0x2dc09c8 /
  0x2dc0f98 the pre-insertion count must also be at least 64 to reach
  0x23a44c0 / 0x23ba690. The subsequent stores at 0x2dc0b76 / 0x2dc1146
  install the sentinel and three header words before the tree search.
  Consequently a hit at 64 stays flat, as does insertion from 63 to 64.
* On an ordinary flat miss the logical rank passes from RDX to RSI.
  The stack row contains 20 key bytes then a gap to +24, or 32 key
  bytes then value at +32. 0x24c00f0 / 0x24be690 are the catalogue's
  alloc insert_mut bodies. After checking rank against updated length,
  the caller stores tag zero. Tree vacancies call 0x26dc140 / 0x26db980
  and successful paths also return zero. The two earlier replacement
  packets establish tag one and exchange of all 72 bytes on a hit.

## Comparison and limits

verify.py checks both threshold predicates and call destinations and feeds
the decoded limits into compare.rs. Each width passed 22,445/22,445 cases
for counts 0 through 66, every hit and gap, four flat heads and one tree
per count. An independent ordered vector indexed by fixture parity checks
all keys, payloads and the prior value. Ten mutations of predicates, call
targets, rank transfer and tag generation were rejected. The Cargo history
test follows a single map through growth, replacement, shrinkage and reuse.

Preservation of sorted unique pairs across conversions and successful
tree insertion is an inference over valid containers. Allocation, native
tree shapes, unwinding and helper internals remain unresolved. The harness
does not execute the target or compare compiled bytes for the enclosing
functions. No normalization, additional registration or full gate requested.
Next trace how the caller consumes both family results before updating the
tracker, including whether a displaced payload affects later votes.
