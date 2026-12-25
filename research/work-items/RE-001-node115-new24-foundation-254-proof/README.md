# RE-001 #3906 — per-attempt timeout in the #115 Hyper connector

Worker new24-foundation-254, foundation. Tested base
`00efe93c37332eb1bddaae5e4ee298a6e3a2415a` plus this change.
Linux x86-64 node #115 `artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Change and prior work

Only `src/hyper-fork/src/client/connect/http.rs` and this packet change.
The crate has no third-party dependencies. The client modules reexport
the connector and the lightweight Uri in lib.rs is independent of this calculation.
The base setter stored a timeout that ConnectingTcp::new ignored.
The constructor now passes it to the remote after resolving ambiguous matches.
The remote retains an owned iterator, compares its remaining slice for equality
and exposes the divided budget on both ConnectPlan paths. Direct remote
construction still defaults to None. External struct literals for ConnectPlan
will need the new field. The local hyper-tls-fork path dependent passes.

The catalogue already assigns all four FDEs below to foundation.
RE-002-hyper-override-socket compared a patched upstream build and
RE-002-node115-dep-forks-hyper-fork-proof demonstrated division in a separate
probe. This integrates the behavior in the actual crate and checks the poll
consumer. No additional window, gate or source attribution requested.

## Observations

`offline.log` records four pcrel .eh_frame starts and ranges with catalogue
body hashes, Capstone VA/hex disassembly excerpts, the full independently
compiled constructor hex and its nine RELA fields. The verifier recomputes
all raw differing offsets without masks. Anonymous relocation names drop
compiler suffixes. The seed catalogue was empty.

* At 0x2e7c100 the fourth argument is saved at rsp+0x38. The +0x58
  sentinel selects the unsplit path at 0x2e7cf06. The calls at 0x2e7cf35
  and 0x2e7d0a5 load +0x40/+0x48 into rcx/r8d. The pair at 0x2e7d1d4
  and 0x2e7d252 reuses these fields via r14/r15d with different rdx
  iterators. All four supply the same stack slot in r9.
* At 0x2e7d9e0 the 1,000,000,000 sentinel skips division. Otherwise
  (end - current) >> 5 supplies the low 32-bit divisor. The zero edge
  at 0x2e7da0c resolves to the same 53-byte diagnostic as the object,
  fork http.rs 546:55 and the call via 0x64df770. The normal return
  stores seconds/nanos at +0x18/+0x20 and the override at +0x28.
* State zero of 0x15aeae0 saves the remote pointer at +0x1b0.
  A tag other than 2 at remote+0x28 selects 0x15aec3e and a one-entry
  iterator. At 0x15aedca the attempt still loads the original remote
  +0x18/+0x20 pair. The call through 0x64e14a8 resolves to 0x2e7db50.
  Its success stores at 0x2e7e53d and 0x2e7e545 place the pair at
  result+8/+16. Two 0x148-byte memcpy calls from rsp+0x198 via
  frame+0x68 to frame+0x1c0 explain the next state-zero reads at
  frame+0x1c8 and [r12]. The non-sentinel branch adds the values
  to rax/edx after the call at 0x15aef61.

## Interpretation and limits

This supports a per-remote, per-attempt Duration computed before address
substitution. The plan models one supplied remote. Family splitting,
fallback scheduling, all intervening future moves, clock implementation
and live reachability of an empty list remain open. No captured code ran.

The optimized test build matches 242/242 bytes through ret including
the two cold branch displacements. Full extent raw equality is 261/367.
The object shares an expect_failed call and cleanup passes 4 and 1
where the target clears edx. Allocator identity, unwinding and full cold
code remain unproved. An exploratory optimized library build emitted 370
bytes including an extra return-pointer move. The test build keeps the
constructor local and out of line. No whole-function equivalence claim.

## Evidence

Change types: non-ui

Test results: make doctor and make verify passed on base. The initial crate
tests passed (7 and 4). The integrated Linux x86-64 run on bf6394f913f3a6657be15c0de2e40ab92ecaa480
passed 10 connector tests and 6 TLS tests. The original seven include
the timeout cases. The other three connector tests cover URI parsing. Replay requires the base Git object, rustc 1.95.0,
Capstone 5.0.7 and pyelftools 0.32. Run from repository root.

```bash
set -eo pipefail
P=research/work-items/RE-001-node115-new24-foundation-254-proof
mkdir -p work
python3 "$P/verify.py" | diff -u "$P/offline.log" -
(cd "$P" && sha256sum -c MANIFEST.sha256)
for crate in hyper-fork hyper-tls-fork; do
  cargo +1.95.0 test --locked --offline -j2 --target-dir work/254-target --manifest-path src/$crate/Cargo.toml
done
```

Proof of change: the identical empty-iterator test with a matching
override and Some(ZERO) fails on the base unit (no panic) and passes
here. None skips division. Three addresses retain the truncated 7s+1ns
budget divided by three even after substitution. The consumed iterator
test exercises both wide division paths. Changing the stride shift in
an in-memory comparison copy from 5 to 4 fails the raw prefix check.

Runtime logs: [offline.log](offline.log) from [verify.py](verify.py).
Only locally compiled Rust tests run. The packet keeps the original comparison
and test output in worker.log. The integrated stdout is in offline.log.
