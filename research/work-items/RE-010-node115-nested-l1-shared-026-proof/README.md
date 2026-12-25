# RE-010 #3914 · Two proposal identifier paths in Linux x86-64 node #115

The coordinator can review two caller bindings for l1-shared, FDEs
`0x59daa80..0x59daf02` and `0x59daf10..0x59db392` (exclusive ends).
Target `artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observed

A focused E8 displacement search found 126 candidates for 0x421dc00.
The FDE index located two 1154-byte candidates. The verifier reads pcrel
FDEs at 0x139e360 and 0x139e3b4 directly from .eh_frame and checks both
callee ranges. The seed catalogue has no entries. Both callers decode to
245 instructions apiece. Offsets below are relative to either entry.

| entry | RCX mode byte | context call | indirect call |
|---|---|---|---|
| 0x59daa80 | +0xb9a | 0x59daad7 | 0x59dae11 |
| 0x59daf10 | +0x170a | 0x59daf67 | 0x59db2a1 |

* At +0x14 mode 3 selects writes of 0x91 at output+16 and byte 15 at
  output+0, then the return block. This bypass precedes the dword tag test.
* Otherwise [RCX] == 1 supplies (RSP+0x40, mode, [state+0x28],
  [state+8], 0) to 0x421dc00. The other edge zeros both 16-byte halves.
* Both branches can reach +0x31f, loading these halves into XMM0/1
  and copying them to RSP+0x120/+0x130. The call at +0x391 takes RDX
  pointing at RSP+0xf0, hence identifier offsets +0x30..+0x4f.
  The RIP slot 0x64e5bd0 has R_X86_64_RELATIVE addend 0x3c348b0.
* A word result of 0x1a2 at RSP+0x60 takes the fallthrough reloading
  the original halves and storing them at output+1/+17 with tag 11.
  Other checks can exit earlier. The CFG checks branch boundaries,
  reachability and required blocks on the path to the tag store.

## Interpretation and credit

Proposal is inferred from the common sink and layout of the previously
documented 0x2484830 in ../RE-010-node115-governance-handlers. The two
entries and call sites had no hex hits in work-item READMEs, Rust sources
or Python tools searched at fe3cb2e3e6458ea72f1e93535bfaa52a2fd1c5cd.
The three charge sites in ../RE-005-node115-event-context-id and the
transfer sites in ../RE-010-node115-event-log-callers are prior work.

src/node115-event-context-id/permutation-adapter/Cargo.toml selects
../../node115-sponge-permutation/lib.rs with no dependencies. The parent
event_context calls base_bytes and overlays the tail. ABI and MessagePack
paths use keccak256_short and the adapter's permute. Arithmetic skips it.
The native direct call is to the identifier routine. The sponge mapping
inside that routine is inherited from RE-005. No new permutation body,
membership, coverage or gate is claimed.

probe.rs is packet-only Rust for the initial branch. It places a mode-3
sentinel in the other layout and tests tag 257 to distinguish a byte test.
Each layout reuses 168 c=0, mode!=3 cases from the parent's cases.tsv
(specification oracle) and four previously recorded inner-function vectors
from RE-010-node115-l1-shared-behavior-emulation. These test composition
only. No node execution, caller emulation or production wiring. The CFG
treats calls as returning, omits exceptional edges and does not prove
intervening callees preserve memory or that all graph paths are feasible.

## Evidence

Change types: non-ui

Test results: Boat Linux AMD64 base ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf,
Python 3.12.3, pyelftools 0.32, Capstone 5.0.7, Rust 1.95.0.
Boat's automatic fast-forward timed out during checkout, leaving unrelated
changes. Parent lib.rs, adapter and parent manifests, cases.tsv and shared
permutation lib.rs matched the reviewed remote revision above.
`make doctor` passed. `make verify` exited 2 at verify_packets with
"Packet file digest mismatch: src/node115-bridge-word-flatten/src/lib.rs"
before packet creation. Clean main status is unknown.

Proof of change: replay from repository root. Each caller has two
corruptions of its in-memory code after digest verification. Changing
the context rel32 and high-half output displacement must fail the
corresponding decoded operand check.

Runtime logs: [offline.log](offline.log) records the static and Rust checks.
No full suite, hosted CI, benchmarks or device checks.

```sh
p=research/work-items/RE-010-node115-nested-l1-shared-026-proof
bash "$p/replay.sh" > work/026replay.log
diff -u "$p/offline.log" work/026replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
