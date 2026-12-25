# RE-012 #3927 gossip reload writes during cleanup unwind

Node-runtime, part-node-runtime-06. Linux x86-64 node #115 only, linked ELF VAs.
Target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base fe3cb2e3e6458ea72f1e93535bfaa52a2fd1c5cd plus this packet and `src/node115-gossip-reload/reload_cache.rs`.

## Evidence

Change types: non-ui

Proof of change: [RE-014](../RE-014-gossip-reload-115/README.md) describes normal
replacement. Here three LSDA call-site entries establish which assignments
finish even if the old value's cleanup unwinds. The new independent Rust
module models the two parser arms using owned values and ordered assignment.

Test results: four existing Cargo tests passed. Five selected paths agreed
at each of two optimization levels. A one-byte mutation changing the payload
landing pad to 0x57d3225 failed the call-site check as expected.

Runtime logs: [offline.txt](offline.txt) contains the static comparison and
Rust output, with source hashes. No target execution. The first implementation
in lib.rs failed make verify because RE-014 pins that file. Restoring it and
building the module from probe.rs preserved the historical evidence.
The dependency-free no_std library exports the comparator only. Its std input
driver takes six words and the adversarial tests cover ordering. The probe
links that library and includes the new module directly. Only the probe uses
std panic catching for this comparison.

## Observations

The connection call at 0x5a62925 enters the 795-byte FDE range
[0x57d2f80,0x57d329b). FDE 0x13770a8 references CIE 0x103d604 and
LSDA 0x3ce244. The verifier reads their PC-relative fields from the ELF,
decodes the ULEB call-site table and follows the selected action-zero pads
to 0x63f0a50, linked via 0x64ee178 to _Unwind_Resume. The parser call at
0x57d304d tests its output dword at stack +0x80 against 2.

| Cleanup call | Landing pad | Explicit object writes on the pad |
| --- | --- | --- |
| 0x57d3102, tag 2 indirect | 0x57d3218 | +0x78 receives r15 from saved stack +0x18 |
| 0x57d313b, other arm calls 0x5249e80 | 0x57d3224 | +0x40 qword then +0x30,+0x20,+0x10,+0 SIMD stores from stack +0x80..+0xc7 |
| 0x57d31a4, other arm indirect | 0x57d3208 | +0x78 receives zero |

The middle pad copies the same 72 bytes as the normal path, then resumes
without the three metadata writes at 0x57d317f/0x57d3189/0x57d3192 or carrier clearing.
The last call occurs after those metadata stores. Both indirect calls require
a nonzero old carrier. The tag 2 arm leaves the payload and metadata alone.
The probe labels old/new payload 1/3, old/new carrier 2/4 and absence 0.

## Reproduce from the repository root

```sh
p=research/work-items/RE-012-node115-part-node-runtime-06-proof
make doctor
make verify
cargo +1.95.0 test --locked --offline -j 2 --manifest-path src/node115-gossip-reload/Cargo.toml --target-dir work/06cargo
python3 "$p/verify.py" >work/06replay
cmp work/06replay "$p/offline.txt"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Python, Capstone, pyelftools and rustc versions are in the log. The verifier
builds with edition 2021, panic=unwind and opt-level 0 and 3 in temporary
work directories. It compares logical state from selected store sequences,
using the previously established normal branches and metadata mapping.
No code-byte equivalence, masks, registered windows or gate credit requested.

## Limits

Payload and carrier are inferred roles. Assume intact stack slots, ordinary
helper returns before each selected fault and no hidden writes through aliases.
The selected exception transfers are conditional. Actual throwability, object
validity after unwind, panics during a second cleanup, diagnostics, allocation,
parser grammar and caller recovery remain open. The research module has no
filesystem or network effects and is outside the runtime build. Next determine
whether the connection caller releases its lock on this unwind path.
