# RE-011 #3922 · eth_getLogs with stored header blooms

Does a sparse or inconsistent header bloom suppress receipt collection even when
the block contains an exact matching log? Which topic combinations reach collection?

Component evm-rpc, Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base bf0aa906413e5f939677e90712503e713629347f. Independent MIT Rust with
repository evm and evm-rpc dependencies.

The supplied lalalune #3922 acceptance task remains valid in this checkout.
RE-011-i3922-evm-rpc-function-inventory corroborates the issue mapping. No
live issue lookup was available. The specific request for interpreted limits,
missing blocks and topics already has evidence in RE-011-i3922-get-logs-limits
and RE-011-i3922-get-logs-scan. The latter documented the bloom predicate and
zero/full examples. RE-011-i3922-evm-rpc-log-bloom-filters compared library
builders. handlers.rs:1653 explicitly excludes header filtering in scan_logs.

## Evidence

Change types: non-ui

Proof of change: filter.rs compiles a LogAdmission into reusable sparse probes
and gates receipt traversal before evm_rpc::handlers::log_matches. It keeps
block-wide indexes across rejected logs and receipt boundaries. The existing
scan would include transaction 1 log 1 for every clear-bit case. The new
adapter excludes it in all 15. results.log records case, target collector
entries and ordered transaction/log index pairs (dash for empty).
Replay compares Rust output to those same live interpreter observations
with no normalization. Only the input columns reach Rust.

Test results: Linux x86-64 on the base above plus this packet, rustc 1.95.0
59807616e, cargo 1.95.0, Python 3.12.3, capstone 5.0.7, pyelftools 0.32,
GNU binutils 2.42. From repository root run

```sh
make doctor
make verify
bash research/work-items/RE-011-node115-i3922-a/replay.sh
(cd research/work-items/RE-011-node115-i3922-a && sha256sum -c MANIFEST.sha256)
```

Doctor completed. Verify authenticated artifacts and imports then failed at
the preexisting tools/elf_index.py packet digest. Replay passed 26/26.
Raw TSV, expected and observed outputs remain under work/i3922-a.
Full repository checks are centralized.

## Observations and interpretation

The authenticated FDE index gives [0x2a2cb70,0x2a2f0c7). Disassemble with
`objdump -d -Mintel --start-address=0x2a2d637 --stop-address=0x2a2e35d artifacts/node/115/hl-node`.
Calls at 0x2a2d6ed and 0x2a2d70a reach 0x1452d50 and 0x1452780.
At 0x2a2de09 read the address vector at r12+0x5d0 and four inner vectors
via r12+0x5f0. A singleton probe yields ascending bit triples
(1437,1550,1834), (234,1514,1558), (1006,1222,1862), (518,622,1274),
(535,907,1702), numbering from the low bit of the final byte.
oracle.py uses these interpreted masks to construct row +0x100 inputs.
The Rust side derives probes independently via evm::keccak256.

At 0x2a2e341 the indirect call through 0x64e21c8 reaches the collector
[0x16bffa0,0x16c0596). Counting entries distinguishes skipping a row
from rejecting every log. The exact union and a superset with both extreme
bits added reach collection. Every single deletion and byte reversal skip it.
With topic 4 required at both ends, its single mask admits the row but neither
four-topic log matches both positions. This supports OR within each group,
AND across constrained groups, then exact positional matching. The sparse
rows deliberately omit unrelated receipt bits to isolate the decision.

## Limits

Uses the existing scan.py static interpreter and its synthetic archive,
allocation, clock, transaction hash and drop hooks. No captured execution.
One admitted block, decoded receipt groups, projected indexes only. The
callback models collector entry, with no claim about physical database I/O.
No storage wiring, timeout, response budget, serialization, execution engine,
whole handler identity or gate change. No registerable machine-code window.
