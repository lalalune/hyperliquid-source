# RE-009 #3923 · Queued Rayon jobs for both batch collectors

ABCI, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Starting from the [two batch drivers](../RE-009-abci-batch-driver/README.md),
which job does each parallel split enqueue? Two vendored dependency
windows only. No gate change.

## Observations

Linked ELF virtual addresses, half-open FDEs. [census.json](census.json)
includes the calls and instruction bytes along each path, object references,
native targets, relocation fields, full frame records and controls.

| Group callback | Bridge | Worker lookup | Join | Job |
|---|---|---|---|---|
| 0x5618890 | 0x5b38500 | 0x59ef4b0 | 0x59e4830 | 0x5667f00..0x5668204 |
| 0x5618990 | 0x5b3a2d0 | 0x59ef1d0 | 0x59de110 | 0x566c1c0..0x566c4c4 |

Each bridge calls the lookup through operand +0x2c1. The lookup
calls the join via +0x9c. The join takes the job address via +0x109
and calls the same bridge via +0x1d5 as the job does via +0xa4.
The job clears the first word before testing its previous value.
Null reaches +0x1c7. Subtraction at +0x5c branches on borrow to
+0x1d9. After the call at +0xa3, the old tag at +0x40 in the job
selects no cleanup (zero), iteration by 32 over groups (one) or
dynamic cleanup. The last path tests the first vtable word before
calling it and skips deallocation for zero size. The result goes
into the job at +0x40..+0x60. The exchange at +0x184 stores 3
and only an old value of 2 triggers the wake call at +0x195.

## Reconstruction and controls

[verify.py](verify.py) concatenates the earlier Rust driver with
[exports.rs](exports.rs) to expose both output vector destructors.
This changes code generation outside the measured functions.
Without the exports both roots reach a 756-byte execute function
and no 772-byte one. With them two builds reproduce the same
[bodies](bodies.bin) and reports. Payload types model layout and
ownership only. Extern callbacks are never invoked.

Each Rust root reaches a distinct 1303-byte join matching outside
its object fields. Follow the join's job relocation and require that
the job calls the very same bridge symbol as the join. Each job
reaches only its own preparation extern. The two execute STT_FUNCs
have identical unplaced bytes and differ in references only at
+0xa4. The association to native jobs depends on the paths above.
The joins are context only.

Each job matches 704/772 raw and 684/684 outside 22 four-byte
ELF RELA fields. PLT32, PC32 and GOTPCREL use addend -4.
The shared TPOFF32 check rejects this two-save panic cleanup.
Independently check both relocations name LOCAL_PANIC_COUNT,
addends 0 and 8, and all 26 bytes at +0x290, including the two
saves between decrement and clear and FS offsets -1120 and -1112.
Only actual object fields are masked. Replay writes each field
using the observed native destination or TLS displacement. This
checks consistency with native placement. It does not predict
link addresses. Each single-byte mutation survives masking exactly
inside the 88 field bytes and fails after placement.

Scanning all 772-byte FDEs finds a third candidate 0x2a164e0.
It differs at six bindings including the bridge and both source
Locations. Exclude it. All six individual substitutions and swapping
the paired bridge pass masking and fail placement for both jobs.

## Gaps

Both LSDAs agree. After personality binding to 0x5cad7b0 the first
object has four extra trailing DW_CFA_nop bytes, the second agrees
exactly. Both frame pairs are retained. Vector cleanup, drain drop
and wake code qualify in isolation. The bridges are 1181 versus
1194 bytes. Checked GOT destinations and normalized Location suffixes
leave helper identity, path prefixes, link layout and dynamic panic
vtable contents open. No first-party, runtime or whole-ELF claim.
Next compare the bridge calls to the group callbacks at operand +0x132.

## Reproduce

Linux x86-64, Python 3.12 with repository dependencies. Same locked
offline dependency build and compiler options as batch-driver
(rustc 1.95.0, LLVM 22.1.2, Rayon 1.10.0, rayon-core 1.12.1,
tikv-jemallocator, edition 2024, opt-level 3, checked overflow,
PIE, ThinLTO, four CGUs, staticlib and saved objects). Static only.
From repository root compare with [offline.log](offline.log).

```sh
d=research/work-items/RE-009-abci-batch-job
rustfmt +1.95.0 --edition 2024 --check "$d/exports.rs"
taskset -c 0-3 python3 -Bu "$d/verify.py" >work/job28fresh.log
cmp "$d/offline.log" work/job28fresh.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x5667f00 --stop-address=0x5668204 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x566c1c0 --stop-address=0x566c4c4 artifacts/node/115/hl-node
```

On a base without these entries, register once with
`bash "$d/register.sh"`, stage the packet and run `make catalogue`.
