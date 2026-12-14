# RE-010 · ForceIncreaseEpoch on node #115

The Linux x86-64 input is `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This change takes central arm 9 from a borrowed request in
`src/action-dispatch/src/selection.rs` through authentication and publication
in `force_epoch.rs`. The optional store on `accounts::AccountState` is shared
with `digest_vote.rs` and `withdrawal_signing.rs`. Their immutable context
snapshot remains available when no publication store is attached.

## Observations

* The signed dword at `0x609f00 + 4*9` selects `0x2bdac35` in the central
  router. Its call at `0x2bdac45` reaches `0x2c08ad0`. After alias
  resolution and the two shared checks, `0x2c08dac` calls `0x2399040`.
  The latter clones the map, appends two words from the payload at +32
  and calls through `0x64e50e8` into `0x36c93c0` with exchange +0x3f08.
* The store holds history at +0, current members at +32, time at +64,
  period at +80, selected epoch at +88 and next epoch at +96.
  `0x36c9417..0x36c9527` advances one period, capping the duration at
  signed 64-bit maximum nanoseconds and falling back to the packed
  maximum moment at `0x4679d0` on a calendar overflow. The existing
  [snapshot publisher](../../../src/node115-validator-snapshot-publication/lib.rs)
  models `0x36cab90`, including its time bucket and bootstrap checks.
* The exact selected key matters. The first history leaf key is at
  +0x218. The initial +0x220 hypothesis selected the missing-key branch
  for a present first key. The index at `0x36c954d` starts at −1.
  On a miss the handler discards 0x9b and calls publication at
  `0x36c9636` with the stored next epoch. The supplied count, epoch,
  nonce and signatures have no say in this decision. The final
  selected-epoch write on the authenticated path is skipped.
* With a selected snapshot, `0x36c95df` rejects more than 10,000 entries
  (0x158), `0x36c9706` rejects epochs at or above 0x0ccc_cccc_cccc_cccc
  (0x154 with the offending word) and `0x36c972e` rejects an epoch below
  the stored next epoch (0x9c). No analogous nonce limit was observed.
* `0x36c9c55..0x36c9ca4` builds the string from 16 bytes at `0x79db64`
  and two immediate bytes. The encoder at `0x44e6980` emits the 160-byte
  ABI encoding of the dynamic string `forceIncreaseEpoch`, epoch and
  nonce. The connection ID is Keccak-256 of that encoding. The Agent
  input at `0x36c9e67` has source `a` for mode 3 or `b` otherwise,
  with chain ID 1337. [vectors.py](vectors.py) independently evaluates
  the EIP-712 message and public recovery for r = s = 1 and both parities.
* Iteration uses 104-byte logical rows. `0x36c9eb2` recovers the address
  from the signature after the 32-byte key before the member lookup.
  The failures are 0x7e for recovery, 0x98 for a missing key or 0x12e
  for a mismatch. The comparison at `0x36ca14d..0x36ca1ae` uses the
  20 bytes at member value +0x34 (ring row +0x54). Ordinary votes use
  the distinct address at value +0x20. Repeated keys are checked again
  even after sufficient weight has accumulated.
* The set of authenticated keys goes to `0x36c7f70` at `0x36ca2b8`.
  Exactly two thirds fails with 0x9d. The two overflow examples in
  [cases.tsv](cases.tsv) also fail. Publication at `0x36ca2dc` must
  succeed before `0x36ca2f1` selects the request epoch. Both publication
  failures map to 0x9c. The snapshot copies current membership and the
  previous moment. At `0x239912c` the latest key goes to a follow-up at
  `0x239914e`. Its error is discarded and the result tag stays 14.

## Scope and checks

[verify.py](verify.py) decodes complete unwind ranges and checks direct
calls, relative relocations, imports, constants and each visited instruction
boundary. It uses the repository's static instruction interpreter with
disconnected synthetic memory from the arm entry. The handler, duration
and calendar arithmetic, ABI encoder including the tail jump into
`0x169de60`, member lookups, weighted fold, publication decision and
latest-key lookup run from the file bytes. The four layouts combine a
ring or single history leaf with a wrapped ring or single member leaf.
The supplied signatures use contiguous logical rows. Large counts reach
only early exits. The verifier checks the exact encoded bytes, Agent fields,
digest forwarding, recovered-address comparison, return codes and state
effects. Each control changes one reached byte in the interpreter's private
instruction view. [records.json](records.json) retains the ranges, hashes,
instruction counts and observed effects including changes in ordering.

The explicit hooks project admission success, container cloning, insertion,
iteration and weight extraction. They provide allocation, copies, comparison,
logging, cleanup, cryptography and the downstream `0x3688f90` response.
Cryptographic outputs come from the independent public fixtures. Native
allocator behavior, full container layouts, cryptographic callee internals,
unwind paths, and downstream side effects are outside this comparison.
`HandlerArgs::EpochPublished` supplies that call to the continuation.
The Rust implementation requires a supplied store and detached rows in
iteration order. Missing state, truncation and malformed detached lengths
are adapter errors. This packet adds no compiled window or identity gate.

## Evidence

Change types: non-ui

Test results: Linux x86-64, worktree based on `043140db1f03cf49f10d462436a5f385ad28abb3`. The exact offline Cargo commands and test results are in [validation.log](validation.log). Clippy with warnings denied passed for action-dispatch. Debug and release passed 227 tests each, snapshot publication 12, staking 46, exchange 129 and the serial local node integration suite 10. Dependencies emitted warnings. `make -k verify catalogue-check reproduce` passed. The separate repository-wide test run had outstanding failures outside these focused checks, including clean-checkout and unrelated order-book comparison tests.

Proof of change: [Five handler tests](../../../src/action-dispatch/tests/handler_admission/force_epoch.rs) exercise the new path through admission, including a subsequent digest vote using the newly selected membership. The replay covers 27 inputs across four layouts, 276,730 instructions, 2,279 distinct instruction addresses and 12 rejected mutations. Run the following from the repository root.

```sh
e=research/work-items/RE-010-node115-force-epoch
python3 -B "$e/vectors.py"
python3 -B "$e/verify.py"
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test handler_admission force_epoch
(cd "$e" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [Offline replay](replay.log), [all observations](cases.tsv), [public vectors](vectors.tsv) and [Cargo output filtered to commands, tests and summaries](validation.log). No captured process, network, chain, private material or user state was used.
