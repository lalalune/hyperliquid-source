# RE-001 #3929 | Cancellation of the three-listener consensus server

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Components consensus and shared runtime dependencies. Registry baseline
`4afce5e6d65973271b125d233b1ac78f8bb36293`. Static work only.
The question left by [accept cancellation](../RE-001-node115-accept-cancellation/)
is which task owns all three listener futures and what it releases on unwind.
[Records](records.json) contain the ELF VA evidence, whole exclusive FDE
ranges, object and target text, field bindings, negative builds and frame
data. [Replay output](offline.log) summarizes the results.

## Observations

* The two constructor paths in [listener port](../RE-012-consensus-listener-port-115/)
  converge at table 0x6447210. In 0x2af0660 the byte at rsp+0xf88
  is cleared and the 0x9a0-byte copy starts at rsp+0x5f0. In 0x2cbbbe0
  the byte at rsp+0x1038 is cleared and 0x2cbdd32 passes rsp+0x6a0 to
  0x2a90fe0. The same relative byte is +0x998. The helper allocates
  and copies 0x9a0 bytes. Both paths load the same table for 0x15d6730.
  All four table LEAs are in those two allocating bodies, including
  their cleanup paths. Direct calls to the task destructor occur only
  at 0x2a910ad and 0x2af3d88 in the pinned FDE scan.
* The only RELATIVE references to 0x2a998b0 and 0x2afa140 are the
  table words at +0 and +24 around size 0x9a0 and alignment 8. Both
  functions read +0x998. Poll has `node/src/consensus/server.rs`
  Locations, writes 2 at 0x2afa2ee and 3 at 0x2afabf5. State 0 drops
  the captures. State 3 first calls 0x2a93410 at +0x430, +0x5f0 and
  +0x7b0. The poll uses the same sequence at 0x2afa39d..0x2afa3ba.
  The other state values return without field cleanup.
* The poll stores a pointer at +0x108, then passes +0x110 and the
  13-byte label `consensus_rpc` to slot 0x64e7520 (0x47710e0). The
  captured task's state 3 releases the semaphore at +0x110 through
  0x64e21f8, calls 0x2a97cd0 at +0x118 and releases +0x108 through
  0x64e6f38. On unwind, 0x2ab9110 handles the +0x110 aggregate.
  The poll also uses that helper on the same offset at 0x2afae08.
* Both active paths deregister each of three consecutive 40-byte
  listeners at +0, +0x28 and +0x50, skip close on descriptor -1
  and call 0x2abbe70. The close slot 0x64dfe78 is a GLOB_DAT import.
  Later captures start at +0x78. A triple at +0x80 uses two distinct
  Arc slots, with the last repeated. The 40-byte sender fields at
  +0x98 and +0xc8 select 0x2ac03f0 and 0x2ac1ea0. Their secondary
  calls reach 0x2cd01d0 and 0x2cd0010 and their channel Arc slots
  resolve to 0x5a8d2f0 and 0x5a8d900. Both have a register-dependent
  call at relative +142. The pair at +0xf0 uses slots 0x64e7258
  and 0x64e7260. The last captured handle at +0x100 uses 0x64e7208.

## Independent Rust and controls

[server.rs](server.rs) models an async move block suspended with the
triple alive. It uses the real OwnedFd and Tokio Semaphore types, the
[shared Arc probe](../RE-001-node115-connection-captures/shared.rs)
and layout substitutes for channel, registration, inner limit and
pending futures. The separate shared crate preserves external Arc
calls. Names and storage types are hypotheses. The opaque destructors
provide potentially unwinding calls and have no implementation credit.
The harness retains the drop entry without running any future.

| ELF range | Bytes | Raw equal | Fixed equal | Fields | LSDA | Fully bound hits |
|---|---:|---:|---:|---:|---:|---:|
| 0x2a998b0..0x2a99f23 | 1651 | 1297 | 1259 | 98 | 292 | 1 |
| 0x2ab5540..0x2ab55a7 | 103 | 83 | 83 | 5 | 28 | 4 |
| 0x2ab9110..0x2ab9159 | 73 | 53 | 53 | 5 | 28 | 1 |
| 0x2ac1fb0..0x2ac2044 | 148 | 120 | 120 | 7 | 36 | 4 |
| 0x2abac90..0x2abace0 | 80 | 57 | 52 | 7 | 28 | 1 |

Two builds agree. The 2,055 bytes include 1,610 raw equal and all
1,567 fixed bytes equal. Only explicit four-byte PLT32 and GOTPCREL
object fields with addend -4 are excluded. [Replay](compare_server.py)
checks opcodes, symbol consistency, local section identity, destination
vectors, relative slot contents, the close symbol and resume PLT
membership. Exact LSDA agreement spans 412 bytes. FDE length, range,
augmentation size and fixed instructions agree outside CIE pointers,
initial PCs and LSDA pointers. No placement is performed.

* Hiding the storage niche with UnsafeCell preserves 1,651 bytes but
  moves fields and changes 51 bytes. Removing one extra word changes
  only byte +11 of the state displacement.
* Reversing the two handle types at +0xf0 preserves every object code
  byte of the task and pair. Six task relocations change symbols.
  The pair also reverses its Arc bindings. Checking only fixed bytes
  would accept the wrong configuration.
* All single low-bit flips, truncation, extension and 31 deliberate
  destination swaps fail. The limit and socket use the same compiled
  bytes as gossip siblings 0x5a50010 and 0x5a51090. Their full target
  vectors differ. The limit shares the exact semaphore drop symbol.
  Multiple fully bound pair and triple hits remain. Only the call
  operands from this task select the instances in the table above.

## Proposed membership and limitations

Add 0x2a998b0 once to the [counter review](../RE-001-node115-counter-owners/)
using table, constructor, field and poll evidence. This produces 10,075
disjoint review intervals, including 707 consensus intervals covering
480,136 bytes. Of those, 170 are raw, 495 relocation-qualified, one
unequal in extent and 41 untested. The four helpers are already rust-core
in the historical registry. In particular, 0x2abac90 is also in
[outer connection drops](../RE-001-node115-outer-connection-drops/).
They receive no additional membership. The poll remains untested.
These are frozen review counts. No full denominator or identity claim,
registry edits or gate updates. The opaque referents, indirect channel
wake targets, exact Arc payload types, CIE and linked ELF remain open.
[Local map cleanup](../RE-001-node115-consensus-local-map/) traces the
+0x108 owner through 0x5a8df90. The 0x2afa140 poll still needs a full
comparison across its suspension and cleanup paths.

## Reproduce

Linux x86-64 repository root with Git history, Python 3.12, pyelftools
0.33, Capstone 5.0.7, rustc 1.95.0 and the cached dependencies of the
foundation-blocking harness. The build uses its locked Tokio library,
one unit and overflow checks. The counter packet's reproduction commands
supply the two previous lists, SHA-256
`6ee6ba2594a930ec255a3263d7d37aa6b5ef9f3bbde0c58d3a7c6d6972886458`,
and the digest-checked xref cache. No captured code runs.

```sh
set -eu
p=research/work-items/RE-001-node115-consensus-task-drop
for x in a b; do
    d=work/counter-$x
    bash "$p/build.sh" "$d/server" "$d/deps"
    python3 -B "$p/compare_server.py" "$d/server" "$d/members.tsv" >"$d/server/run.log"
    diff -u "$p/offline.log" "$d/server/run.log"
done
for f in normal.o reverse.o hidden.o short.o members.tsv; do
    cmp "work/counter-a/server/$f" "work/counter-b/server/$f"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use a final `--write` to regenerate records.json.
