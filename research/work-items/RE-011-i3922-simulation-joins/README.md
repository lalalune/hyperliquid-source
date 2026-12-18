# RE-011 #3922 · Joining the two simulation workers

Component evm-rpc, base def114e978. Linux x86-64 node #115,
artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Which output layouts reproduce the call handler's join poll and the
estimate handler's join cleanup? Two new dependency windows. No gate change.

## Reproduce

Run at repository root on Linux x86-64 with Python 3.12, pyelftools 0.33,
Capstone 5, GNU binutils 2.42 and rustc 1.95.0 (59807616e).
Use the locked crates from RE-002-node115-tokio-driver-link/probe.
Only the fetch step needs the network on a cold cache.

```sh
set -eu
p=research/work-items/RE-011-i3922-simulation-joins
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path research/work-items/RE-002-node115-tokio-driver-link/probe/Cargo.toml
python3 -B "$p/rebuild.py" >work/joins.log
cmp "$p/offline.log" work/joins.log
for r in 2e4ac30:2e4adac 2deed90:2deee35 2e4af00:2e4b10c 2df4990:2df4e3c; do
    objdump -d -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} artifacts/node/115/hl-node
done
```

[Rebuild](rebuild.py) contains the exact offline Cargo and rustc arguments.
It compiles the existing driver for its full-featured Tokio 1.53.1 and
tikv-jemallocator 0.6.0 rlibs. [Probe](probe.rs) takes the poll function
pointers, compiling under ThinLTO, 16 units, overflow checks, -O,
save-temps and linker=true. No captured binary or probe is run.
Use --write to regenerate the records and object bytes and --register
to replay the overlap-checked shard registration.

## Evidence

- Change types: non-ui
- Proof of change: Two complete previously absent FDEs match from one compilation. [Input pins, raw difference offsets, ELF bindings, unwind records and controls](records.json) accompany the [original unplaced bytes](joins.bin).
- Runtime logs: [Offline replay](offline.log).
- Test results: Two independent builds match. Both same-size controls fail. A changed opcode, wrong TLS register, missing field and truncated extent fail. Shifting each of the 17 references independently by eight survives masking and fails placement.

ELF virtual addresses with exclusive ends. The handler routes follow
[the permit mapping](../RE-011-evm-permit-routing-115/) and the
[task stages](../RE-011-i3922-task-stages/). The verifier rechecks direct
calls within their enclosing FDEs.

* At 0x2a2a554 eth_call calls 0x2e4ac30..0x2e4adac. The poll initializes
  the output word to 0x8000000000000004. The TLS displacement -0x1130
  also appears at 0x2e4ab00 in a neighboring join poll. The initialized
  budget at +0x44/+0x45 is decremented when constrained and nonzero.
  Zero defers the waker through slot 0x64e0520 with 0x64c6648 naming
  tokio/src/task/coop/mod.rs line 397 column 13. At 0x2e4acd7 the poll
  invokes slot +24 of the task table loaded at +16. It copies 160 bytes
  and restores the constrained budget on pending. Both 0x2e4ad65 and
  0x2e4ad99 call 0x2df4990.
* At 0x2a22a11 eth_estimateGas calls 0x2e4af00. Its unwind call at
  0x2e4b0f9 reaches 0x2deed90..0x2deee35. Tags 39 and 37 return.
  Tag 38 tests the pointer at +16. A non-null pointer uses the table
  at +24 for optional destruction, size and alignment. A zero size
  skips deallocation. Other tags tail-jump to 0x2dfd080. The two calls
  through 0x64df4a0 cover ordinary and exceptional sized deallocation.

## Interpretation and limits

The probe reuses the MIT [call output](../RE-011-i3922-call-result/output.rs)
with Outcome aligned to 16 and the 37-variant Api layout from
[stage.rs](../RE-011-i3922-task-stages/stage.rs). EstimateError models
96 bytes with the Api at zero. The tag interpretation is pending,
successful estimate, JoinError or API failure. Private fields, exact
success type and original alignment attributes remain inferred. Removing
Outcome alignment changes offsets 13, 195 and 322 in the call poll.
Adding an Api variant changes the three estimate tag comparisons at
10, 15 and 20. Both changes are compiled together in the control.

| FDE | Raw equal | Outside fields | Fields | LSDA rows | Masked matches among equal lengths |
|---|---:|---:|---:|---:|---:|
| 0x2e4ac30 | 326/380 | 325/325 | 13 | 7 | 1/104 |
| 0x2deed90 | 151/165 | 149/149 | 4 | 2 | 1/154 |

Zero fully raw-equal bodies. 477/545 raw, 474/474 outside sixteen
four-byte PC32, PLT32 or GOTPCREL operands and one seven-byte
GOTTPOFF load. The IE-to-LE rewrite preserves r13 and uses the
neighbor's displacement. Placement reproduces all 545 bytes.
CIE, frame programs, personality, LSDA and filters agree for both.
Target address bindings follow the earlier [Tokio placement](../RE-002-node115-tokio-join-handle-polls-link/).
Resolving the two destroy roles by site is a layout hypothesis.
Target helper bindings do not prove transitive code or data identity.

Excluded from both numerator and denominator are the call result drop
0x2df4990 (1020 compiled vs 1196 target) and estimate join poll
0x2e4af00 (363 vs 524). The latter inlines the tag and box cleanup on
budget exhaustion in the target. Next isolate that inlining decision.
The indirect task and panic payload tables, allocator, executable layout
and complete evm-rpc denominator remain open.
