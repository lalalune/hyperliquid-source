# RE-007 #3916 · Maintenance caller row ownership on #115

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial base `9db3ecb8aeb997a60d0e196669550811521923cf`.
Final tested base `91fcc29cc492e69603a187bfca572386dc39fd7f` plus this packet.
All addresses are ELF virtual addresses, ends exclusive. Static offline only.

## Question and scope

Who owns the candidate rows during maintenance, including an unwind through
the subtraction report? The existing RE-001-node115-position-risk-candidate-scan
assumes normal setup returns. RE-015-node115-part-info-api-03-proof studies
overflow events. RE-007-node115-i3916-pair-b measures the inner unwind tables.
This packet connects the producer and caller cleanup paths across that inner
boundary. The seed list is empty. The caller at 0x2f063f0 has no registered
byte window on this base.

`src/node115-margin-range/margin-leaf-a/Cargo.toml` describes a dependency-free
arithmetic model. The parent's manifest declares no child dependency. Neither
the callback nor ZeroScale establishes native unwind behavior. The info-api
position adapter already models the magnitude. No new production Rust, probe
build, shared edits, byte registration or gate change is claimed.

## Observations

[Offline output](offline.log) includes actual frame extents, call-site bytes,
three exception tables, decoded rows and ELF bindings. The verifier uses the
FDE index as a locator, parses .eh_frame and checks internal branch boundaries.
It treats calls as returning for ordinary reachability and tests dominance
by deleting each selected instruction from that graph.

* At 0x2ee4b00 the collector writes (0,8,0) on its empty path. Allocation
  uses RBX times 32. The initial triple is RBX, returned pointer, 1. The
  call at 0x2ee543e passes 8 and 32 and reloads the pointer. Its cleanup
  at 0x2ee54b9 uses local +8/+16. At 0x2ee544d the collector publishes
  the triple. Its caller supplies rsp+0x88 at 0x2f065c1. The collector
  call itself has no caller landing pad.
* The next call at 0x2f065ed passes the signed word's unsigned magnitude
  and rsp+0x168 through slot 0x64e8ba8 to 0x38b54b0. Both division widths
  subtract the selected qword and converge on the borrow report when needed.
  The report at 0x38b55b8 has no local landing pad. The caller LSDA covers
  the maintenance call with cleanup 0x2f06adb, also used by four other
  calls. It takes size units from +0x88 and the pointer from +0x90.
* The stores at 0x2f06670 and 0x2f06688 save these words at +0x18/+0x28.
  They dominate four later protected calls and the ordinary release. Three
  later landing addresses converge at 0x2f06afc. Both cleanup paths preserve
  the exception in RBX, skip release for zero capacity and otherwise call
  0x635de30 with pointer, capacity shifted left five and zero. They resume
  through the verified _Unwind_Resume PLT entry. The normal path uses the
  same release arguments. The length at +0x98 controls entry to the scan.

## Interpretation and limits

The evidence supports a transfer of responsibility for a 32-byte row buffer
from collector to caller on successful collection. A propagated unwind from
the maintenance report would release the original buffer before resumption.
This is conditional on ordinary ABI behavior and unwind propagation. No
actual throw, allocator internals, runtime reachability or whole scan
equivalence is established. No captured code ran.

For the coordinator, the existing 0x448b800 position-summary window has
326/359 raw bytes equal. Its registered GOTPCREL field +172, addend -4,
is predicted from the unique RELATIVE slot for the leaf, independently
witnessed by the scan. All four differing bytes agree with the prediction,
leaving 29 other differences outside this check. No masks or patching.
This is a binding for an existing row only. The new cleanup evidence is
a candidate for a future caller rebuild, with no new registerable body.

## Evidence and replay

Change types: non-ui

Proof of change: [verifier](verify.py) and [raw log](offline.log).
The negative control changes LSDA byte +12 from eb to e9 in memory. The
result still names a valid instruction boundary but selects the late
cleanup before the saves. The verifier rejects that binding separately
from the digest. [Checks](checks.log) records the five child tests and
the independent base failure. Tool versions are in both logs.

Run from repository root with the existing authenticated index.

```sh
make doctor >work/052doctor 2>&1
make verify >work/052verify 2>&1
p=research/work-items/RE-007-node115-nested-risk-052-proof
cargo +1.95.0 test --locked --offline -j2 --manifest-path src/node115-margin-range/margin-leaf-a/Cargo.toml --target-dir work/052cargo >work/052tests 2>&1
python3 "$p/verify.py" >work/052replay
cmp "$p/offline.log" work/052replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```

Doctor passed. Before packet creation make verify stopped at the existing
perp_trade_limits.rs packet digest mismatch. After Boat advanced main, doctor,
verify, all five tests and packet replay passed on the final base.
Online PR counts were unavailable under the offline assignment. Integration
review and the full suite remain with the coordinator.
