# RE-008 #3926 · Same-map selected weight comparison

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested on base `98827506961288d8db81c904c03a5038cb9adc07` with this packet
and the accompanying lib.rs and selected.rs changes. Independent Rust and checks under MIT.

## Scope

In src/node115-weighted-fastfold, lib.rs previously accepted unrelated status,
basis and spans. input_only_driver.rs only exercises that interface.
selected.rs could already look up keys and expose a resumable sum.
selected_tests.rs freezes those observations and admission refusals. The new
selected::selected_gate takes a single admitted map and key cursor, including
duplicate occurrences and retained cursor state that a fresh BTreeSet cannot
express. It shares the checked total and wide decision with weighted_gate.
Both paths use core only. Tests use std. No Cargo dependencies or new ABI.

## Observations

[Offline disassembly and checks](offline.log) use original ELF VAs. The verifier
parses four .eh_frame records at the indexed offsets, confirms ranges, decodes
all 1,657 bytes (422 instructions), checks local jump destinations and pins
selected branch conditions and calls. No operand masks.

* 0x3bcadaa saves RDI at stack+0x90, within the first argument prepared at
  stack+0x48. The second argument at stack+0 derives from the same RDI.
  The negation overflow split leads to tree setup or flat capacity, count
  and head loads. For admitted nonempty flat rows head < capacity, so
  0x3bcadfb computes capacity minus head. Unsigned JA at 0x3bcae04 takes
  the wrap path only for count greater than that space. Otherwise the end
  is head + count and prefix length zero. Empty spans use zero offsets.
  The three shifts scale by 32 and EDI becomes 2. 0x3bcae73 calls 0x422e280.
* 0x422e290 calls 0x43516d0. Calls reach key advance 0x37c5980 and flat
  search 0x4553fd0. Carry after the add at 0x4351714 bypasses the next
  advance and clears EAX. Normal completion sets it to one. RDX gets R15
  in both cases. R14 and RBX retain those two results in the caller.
* Tag 2 uses +24 loads and 32-byte advances with span exchange at
  0x422e320. The other path calls 0x37c4430, which checks and decrements
  remaining at +64 and forms a value address in RDX at 0x37c45fd.
  Both accumulation carries target 0x422e3f3. The status check follows
  iteration. Shift/double and unsigned MUL by three feed CMP/SBB/SETB.

## Interpretation and challenge

For admitted rows, physical index (head+i) modulo capacity visits the same
tail then prefix. Tree Walk visits internal rows between their child subtrees.
We rely on the existing [selected proof](../RE-008-node115-checked-selected-fold/PROOF.md),
[caller](../RE-001-node115-foundation-quorum-caller/README.md) and
[comparison](../RE-001-node115-foundation-quorum-fold/README.md) for lookup,
iterator and layout premises. Both sums must fit u64 and twice total must be
strictly below three times selected. A fresh total includes every duplicate
even when lookup chooses just the first prefix equality.

[cases.rs](cases.rs) checks 1,264 capacity/head/count/subset combinations
through capacity six. Powers of two give selected weight directly from the
subset mask. Integer division gives the excluded threshold before rotation.
Unused storage holds MAX. Additional tests cover seam equality, tree internal
and leaf weights, unselected overflow and three repeated selections of MAX.
The second selection carries with low word MAX-1, which would pass if accepted.
The cursor retains one occurrence, then passes on resume and fails on exhaustion.
The compiled status mutant fails precisely that first assertion. A separate
in-memory JB to JAE corruption preserves the jump destination and fails the
condition check after digest authentication.

## Evidence

Change types: non-ui
Test results: Rust 1.95.0 at opt-level 0 and 3 with overflow checks, 42 existing and 4 new tests per profile.
Proof of change: Reproduce from repository root with the commands below.
Runtime logs: [Static checks and rebuilt Rust only](offline.log).

```sh
p=research/work-items/RE-008-node115-part-consensus-01-proof
make doctor
make verify
python3 "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Uses pyelftools 0.32 and Capstone 5.0.7. Static semantic comparison only.
No captured execution, linked identity, new registerable byte windows or gate
credit. Duplicate and resumed inputs are conditional view tests. Reachability
from production validator sets, pointer validity and iterator ABI remain open.
Full suite and integration checks deferred to reviewer.
