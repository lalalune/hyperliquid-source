# RE-012 #3911 transport-08 shared TCP and LZ4 ceiling

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested on base `9ec5f780ecdb112366fdb99e1096568d990782c7` with the accompanying
lib.rs and packet changes. The submission identifies the resulting commit.

## Question and observations

[The previous composition](../RE-012-tcp-stream-frame-lz4-115/README.md)
left equality of the two limits open. In the selected reader the initial copy
at 0x2b7892b/2f moves owner +0x20 to +0x28. Two direct calls to 0x2b780d0
supply header results (see [header analysis](../RE-012-tcp-frame-plan-115/README.md)).
At 0x2b7903f the unsigned qword at RBX+0x28 must be at least the
zero-extended wire length for JAE to take the admission branch.
SETE records flag equality to one at +0x50. After completion, the nonzero
arm reloads the same qword into RCX at 0x2b79abd. RSI and RDX receive
the buffer and length. The RIP-relative call through 0x64e7790 resolves
via RELATIVE to 0x477f8c0. After the short-input branch, the decoder reads
a little-endian dword into R13D and branches below at 0x477f8fc when
RCX is smaller. The [decoder analysis](../RE-012-lz4-decode-115/README.md)
supplies the limit error interpretation and terminal literal semantics.

The verifier reparses .eh_frame and partitions three unwind ranges.
It follows direct branch targets and fallthrough from the admitted arm,
stopping at the transform call, treating other calls as returning.
Of 361 reachable instructions, 311 can reach that call. None writes
RBX or directly stores through RBX across bytes +0x28..+0x2f.
This supports a single ceiling assuming SysV register preservation,
stable owner state and no aliased or helper writes to the field.
This graph excludes suspension and reentry, and includes syntactically
possible paths without testing feasibility. No general caller default,
async lifecycle, ABI or compiler-byte identity is inferred.

## Evidence

Change types: non-ui

Proof of change: `Limits::shared(maximum)` binds the two checks in
src/node115-tcp-stream-frame-lz4/lib.rs. Explicit split limits remain a
host option. The sole library unit's read_frame uses the local
node115-tcp-frame-plan for header, admission and chunks, then local
node115-lz4-decode for compressed payloads. Neither has further dependencies.
Private fill, retry and stream position remain synchronous adapter policy.
A six-byte wire payload with one literal and capacity seven passes the
outer gate at six and fails the inner gate even though output would fit.
Changing capacity to six admits it. The probe tests all flags, six capacity
values and seven ceilings against the decoded branch predicates.
It checks 3,072 outer rejects, 7,650 raw results, 24 decoded literals
and six inner rejects with zero differences. Changing the actual load's
displacement in memory to +0x30 breaks the field comparison as required.

Test results: Boat Linux AMD64, Rust 1.95.0, Capstone 5.0.7, pyelftools 0.32.
Baseline make doctor and make verify passed. Both test profiles passed 11/11,
format and byte-for-byte replay passed. Full suite and catalogue checks
remain with integration. No new registered window or gate requested.

Runtime logs: [offline.log](offline.log) contains static disassembly and
independent Rust output summary. No captured code executed. Replay from root:

```sh
set -e
p=research/work-items/RE-012-node115-part-transport-08-proof
m=src/node115-tcp-stream-frame-lz4/Cargo.toml
cargo +1.95.0 fmt --check --manifest-path "$m"
cargo +1.95.0 test --offline --locked -j2 --manifest-path "$m"
cargo +1.95.0 test --offline --locked -j2 --manifest-path "$m" --release
python3 "$p/verify.py" >work/transport08-replay.log
cmp "$p/offline.log" work/transport08-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
