# RE-012: firewall entry filter and diagnostic threshold

Component node-runtime, issue #3927; integration constraint for #11358.
Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit `06873047c6`. All addresses below are ELF virtual addresses.
Owned complete FDE `0x4d56d10..0x4d571fe` (1,262 bytes), below `0x4fac710`.
Intended files: this packet and `tests/test_node115_runtime_low_firewall_gates.py`.

## Observations

The existing firewall model computes set differences but does not model this
function's entry filter or the branch that gates its diagnostic. Static analysis
of this previously unchecked FDE establishes the following constraints:

* The global pointer comes from relative relocation slot `0x64e0918` and resolves
  to `0x64f06c0`. A nonzero word at global +0x50 calls through `0x64df9f0`
  (destination `0x5c87d50`) before reading the byte at +0x48 again. If that helper
  does not return, the filter is never reached. Its initialization semantics
  are inferred, not established here.
* Both paths converge on the same filter. A mode byte above 18 proceeds.
  Otherwise `bt` against `0x50006` returns immediately for exactly 1, 2, 16
  and 18. The mode names are unresolved; this is not a chain-name mapping.
* At `0x4d57084`, the count at stack +0x10 being nonzero proceeds to the predicate.
  If it is zero, the count at +0x110 must exceed **6**, unsigned, to proceed.
  Otherwise execution goes directly to cleanup at `0x4d5716a`.
* The selected path calls `0x1629690` through slot `0x64e0990`, then passes that
  result and the saved fifth input to `0x154ce40` through `0x64e0008`. A zero AL
  skips the diagnostic. A nonzero AL reaches its argument construction and
  indirect call at `0x4d57164`, destination `0x150b310`.
* The format template at `0x439ec4` names `abci_minus_firewall` and
  `firewall_minus_abci`. Formatting, helper behavior and the association of
  each count with a named difference are not reconstructed here. Calling the
  predicate a time limiter would require additional callee evidence.

The full objdump output is retained. The verifier checks the complete FDE,
branch instructions including signed displacements, field offsets, reference
kinds, relative slots and destinations. It checks the diagnostic label too.
No broad decompilation or captured binary execution was used.

## Independent projection and evidence

Change types: non-ui

Proof of change: `model.rs` independently expresses four exits: filtered,
threshold not reached, predicate false, and diagnostic path. It covers the mode
byte after any successful initialization and the two counts after collection.
It does not replace the complete function or call its opaque helpers. 12,800
vectors cover every mode byte, each pair of counts in `{0,1,6,7,u64::MAX}` and
both predicate outcomes. Expected vectors are derived from authenticated native
mask, bound and threshold immediates. This includes the six/seven boundary,
unsigned high counts and asymmetric zero/nonzero tests.

Test results: `verify.py` compiles this std-only model twice with Rust 1.95.0,
edition 2021, opt-level 3, ThinLTO, checked overflow and emitted relocations.
It requires byte-identical complete model ELFs and compares both executions
with the native-derived vectors. No Cargo dependencies or allocator identity
are claimed. Every checked instruction/reference/label byte is flipped
individually and rejected; unit tests additionally redirect the predicate call
to the other valid helper slot. `records.json` preserves hashes and counts.

Runtime logs: `offline.log`. The complete `make test` run was started but
interrupted in the early ABCI files (3,444 files total); no full-suite pass is
claimed. Focused tests pass. Commands from repository root:

```sh
python3 research/work-items/RE-012-node115-runtime-low-firewall-gates/verify.py
python3 -m unittest -v tests.test_node115_runtime_low_firewall_gates
```

This advances #11358 by identifying the native conditions an integrated firewall
diagnostic must preserve. No integration or container behavior is changed until
the global mode mapping and helper contracts are established. The current
set-difference model alone is insufficient evidence of this behavior.

## Limits and next step

Partial semantic reconstruction only: **zero registered windows**, no full-body
compiled-byte claim, no relocation-normalized match, and no gate changes.
Whole-function allocation, iterator/difference implementation, cleanup/unwind,
global initialization and helper/data identity remain open. Next identify the
predicate at `0x154ce40` and trace the two count fields to their difference
arguments before adding this policy to the integrated node.

The earlier greeting investigation at `0x2cd8270` did not close its mismatch;
its experimental outputs remain ignored under work/ and earn no credit.
