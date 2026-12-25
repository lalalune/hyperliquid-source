# RE-002 #11389 · revm journal functions with foldhash address maps

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Dependency code (vendored-crates), registered under `evm` like the other revm packets. Static comparison only.
No gate change.

## Result

7 complete `.eh_frame` `.text` FDEs (4,196 bytes, 3,943 raw-equal) are relocation-qualified matches of
6 compiled bodies of unmodified published crates. Every byte outside the 4-byte relocation fields is equal.
The relocation fields are not compared; `census.py` checks that, inside each window, every relocation symbol
resolves to one #115 address and that no two named functions share one (21 symbols; 3 of them resolve to
different addresses in different windows because #115 keeps one copy of some callees and data per codegen unit).

| #115 FDE | Bytes | Raw-equal | Function |
| --- | ---: | ---: | --- |
| 0x2973130 | 772 | 729 | revm-context 41.0.0 `JournalInner::commit_tx` |
| 0x4324d60 | 772 | 729 | same body, second copy |
| 0x4322450 | 1036 | 989 | revm-context 41.0.0 `JournalInner::discard_tx` |
| 0x4323110 | 351 | 311 | revm-context 41.0.0 `JournalInner::set_code_with_hash` |
| 0x4324300 | 388 | 361 | revm-context 41.0.0 `JournalInner::eip7708_emit_burn_remaining_balance_logs` |
| 0x4f00920 | 364 | 340 | revm-interpreter 41.0.0 `<ExtBytecode as LoopControl>::set_action` |
| 0x5bd06a0 | 513 | 484 | `drop_in_place::<Option<alloy_trie::proof::ProofRetainer>>` |

The two copies of `commit_tx` reuse one compiled body; their call and
data fields point at per-copy #115 addresses. These fields were not linked by us.

`drop_in_place::<CallOutcome>` (0x4357a90) was dropped from this packet: `node115-i11389-calloutcome-4357a90`
(packet RE-002-i11389-revm-call-outcome-drop) registered it from source first.

The three `checkpoint_revert` copies (0x29710e0, 0x4322f30, 0x5463410) are not part of this packet: they are
already registered from source by [RE-011-node115-journal-checkpoint-revert](../RE-011-node115-journal-checkpoint-revert/) and are left out.

## What changed against the earlier harness

The harness is the one of [RE-002-i11389-revm-optional-cfg](../RE-002-i11389-revm-optional-cfg/) with one line
changed in `harness/lib_revm/Cargo.toml`: alloy-primitives `=1.6.1` with the `rand` feature instead of `=1.5.2`.
`cargo update -p alloy-primitives` also moved some unrelated crates (sha3, keccak, digest); the committed
`harness/Cargo.lock` is the exact graph.

Observation: the #115 state lookup 0x3ed7e80 (`HashMap::get_mut`, already registered by another packet) hashes the
20-byte address with a folded multiply of a per-map seed (`[map+0x20]`) and a global seed read through the GOT
(0x64dfa78; `lookup.py` prints the instructions). That is `foldhash::fast`. alloy-primitives 1.5.2 hashes `AddressMap` keys with FxHasher
(`map/fixed.rs`: `FbHasherInner = rustc_hash::FxHasher`); 1.6.1 and 1.7.3 use
`foldhash::fast::FoldHasher`. revm-state 41.0.0 defines `EvmState = AddressMap<Account>`, so the journal functions
that look up accounts change with that version. `rand` came from
[RE-002-revm-context-features](../RE-002-revm-context-features/), where it was needed for `incr_balance`.

Inference, not proved: the #115 build resolves alloy-primitives 1.6.x (or later) for revm. 1.7.3 was not tried.

## Controls

- `census.py --survey` on a build of the earlier harness (alloy-primitives 1.5.2, no `rand`): 6 of the 7 targets
  have no relocation-qualified body (lengths 1020/549/398 against 1036/351/388, or same length with 476-629
  raw-equal bytes). `ExtBytecode::set_action` qualifies in that build too;
  the earlier census only looked at instruction-table handlers, so it was never registered.
- Two independent builds give the same bodies; `--rebuild` finds all 6 bodies in a fresh build.
- `tests/test_dep_revm_foldhash_journal_115.py`: a one-bit change in each body and a one-byte shift of each
  target window are refused, and a moved extent fails `check`.

## Not matched (next steps)

- `eip7708_burn_log` and `eip7708_transfer_log` are compiled by this harness but were not compared here;
  0x4323270 (`eip7708_transfer_log`) is already registered by another packet (`lookup.py` output).
- revm-bytecode `Bytecode::new_legacy` is not located in #115 yet.

## Reproduce

    sh research/work-items/RE-002-i11389-revm-foldhash-journal/build.sh OUT1
    sh research/work-items/RE-002-i11389-revm-foldhash-journal/build.sh OUT2
    python3 research/work-items/RE-002-i11389-revm-foldhash-journal/census.py --generate OUT1/x86_64-unknown-linux-gnu/release/deps OUT2/x86_64-unknown-linux-gnu/release/deps
    python3 research/work-items/RE-002-i11389-revm-foldhash-journal/census.py

`offline.log` holds every command and output behind the numbers above. MIT licence for the harness;
`REVM-INTERPRETER-LICENSE-MIT` is revm's licence.
