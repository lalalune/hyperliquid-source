# RE-011 #3922 · Which stage does the simulation worker discard?

Component evm-rpc. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 62451f3f97. MIT. Static evidence, no gate change. This follows the
two task tables and stage destructors in RE-011-i3922-task-stages.

## Reproduce

Linux x86-64, repository root, Python 3.12, Capstone 5.0.7, pyelftools
0.33, binutils 2.42, rustc 1.95.0 (59807616e). No program is run after
linking. No Cargo dependencies. The actual inputs and commands are in
check_tls.py and offline.log.

```sh
set -e
p=research/work-items/RE-011-i3922-task-consumption
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check_tls.py" >work/consume.log
cmp "$p/offline.log" work/consume.log
for a in 2a9aaa0 2a965b0; do
  objdump -d -Mintel --start-address=0x$a --stop-address=$((0x$a+261)) artifacts/node/115/hl-node
done
readelf -rW artifacts/node/115/hl-node | grep 064df508
```

The independent Rust model follows the scope of Tokio 1.53.1
runtime/task/core.rs set_stage. As in the previous packet, jobs.rs
combines simulation-jobs/harness.rs with task-stages/estimate.rs.
The probe appends consume.rs to task-stages/stage.rs, using the system
allocator for linking. The separate ctx.rs rlib keeps task context
across the crate boundary. The script inspects post-ThinLTO objects in
temporary directories. --cfg estimate selects the second input, --cfg
neighbor the negative. --write refreshes records.json and consume.bin.
--register checks overlap before upserting the dependency windows.

## Evidence

ELF VAs and exclusive ends. Each worker directly calls one measured body.
The two calls in each body resolve to the corresponding stage destructor.

| Method | Worker call | Callee | Normal and unwind stage calls | Target |
| --- | --- | --- | --- | --- |
| eth_call | 0x2b21fab | 0x2a9aaa0..0x2a9aba5 | 0x2a9ab13, 0x2a9ab6f | 0x2a97740 |
| eth_estimateGas | 0x2b2a906 | 0x2a965b0..0x2a966b5 | 0x2a96623, 0x2a9667f | 0x2ac9380 |

The stack replacement starts with dword 2. The incoming word at +0x10
is installed at TLS base fs:-0x1130 plus 0x30. State byte +0x48 selects
already initialized (1), unavailable (2), or registration via GOT
0x64e0510 with destructor 0x5cdf410. The saved prior word is zero on
the unavailable path. The normal path drops the old stage at +0x20,
copies 0x250 bytes through memcpy slot 0x64df508 and restores the prior
word if TLS is available. The cleanup after an unwinding stage drop
also copies the replacement before calling the guard drop via slot
0x64e18e0. Registration failure instead drops the stack replacement.
The task ID and Consumed labels are inferred. See also
RE-001-node115-tls-context-install for the independent cell coordinates.

## Comparison and limits

Two builds per mode agree. One 261-byte compiler body, two distinct
dependency FDEs, 210/261 and 212/261 raw, zero raw-equal bodies.
Each matches 210/210 outside twelve four-byte ELF fields and the three
bytes of the register-preserving GOTTPOFF IE-to-LE rewrite. The field at
+34 has signed displacement -0x1130. The other fields are PC32, PLT32
and GOTPCREL. The checker binds both stage calls, TLS slot and register,
GOT entries and memcpy import. records.json retains relocation details,
raw mismatch offsets, FDE/CIE, all seven LSDA rows and 48 exception bytes
per body. A shortened frame, omitted field, TLS register corruption,
changed TLS displacement and changed call destination are rejected.
Reading the neighboring word differs at unmasked offset 30.

Only the wrappers qualify. The local TLS destructor is 15 versus 71 B.
The two local stage drops in this system-allocator build are 359/216 and
361/214 B. The separate task-stages packet compares those target bodies
in its allocator context. No claim of a unified build or closure of
the context destructor, guard, runtime, unwind personality or scheduler.
Next trace the concrete guard drop at 0x5cf6e20 back to the TLS slot.
