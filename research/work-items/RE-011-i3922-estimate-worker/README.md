# RE-011 #3922 · Unstarted eth_estimateGas work

Component evm-rpc. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Based on e43bdbdda5, RE-011-i3922-task-stages and the simulation-jobs
model. MIT. Static comparison only. No gate change.

## Reproduce

At repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Python 3.12, Capstone 5.0.7, pyelftools 0.33 and binutils 2.42.

```sh
set -e
p=research/work-items/RE-011-i3922-estimate-worker
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/worker.py" >work/estimate.log
cmp "$p/offline.log" work/estimate.log
objdump -d -Mintel --start-address=0x2ac5c70 --stop-address=0x2ac5e50 artifacts/node/115/hl-node
```

Identical std-only source to the estimate mode of stages.py. Copy
stage.rs and concatenate simulation-jobs/harness.rs and estimate.rs as
jobs.rs. See offline.log for the exact command in that temporary directory.
No link, execution or Cargo dependencies. Use --write to regenerate
records.json and estimate.bin, --register for the overlap-checked upsert.

## Evidence and comparison

ELF VAs. The handler 0x2a225c0 calls the worker factory at 0x2a229e9.
Its call at 0x2b3ab34 and the stage-0 tail at 0x2ac940e both reach
[0x2ac5c70,0x2ac5e50), FDE 0x117ad34. The initial Arc at +0x220
is released before 0x2ac0c20. The optional map control pointer is at
+0x1e0, mask at +0x1e8 and live count at +0x1f8. Zero cases skip the
table, allocation or bucket loop respectively. Each live bucket has
stride 0xd8 and calls 0x29ef890 on the value. The compiler reloads
+0x1e0 for the sized free. A nonzero count at +0x230 takes the permit
release path via 0x5ce5310. The permit Arc is released in either case.
The unwind paths call the tuple, raw table and permit at 0x2ac5deb,
0x2ac5e23 and 0x2ac5e3d respectively.

With one codegen unit the earlier model gave 216 B or 489 B (inline
thresholds 300 or 400). Keeping 400 and requesting 16 codegen units
emits two worker copies. Both agree across two builds. Register once.
421/480 bytes raw, 420/420 outside 15 four-byte PLT32/GOTPCREL fields,
zero unmasked differences. CFA, 11 LSDA rows and 76 bytes at 0x25c6bc
agree. The same compilation also qualifies both 298-byte tuple copies,
both 129-byte permit copies, the 224-byte RawTable at 0x2a03780 and
214-byte stage at 0x2ac9380. These already have windows. No extra credit.

The checks resolve the worker and helper references against the object
symbol or local section and the target displacement or GOT. The stage
reference resolves to its own codegen unit's worker. A diverted request
call survives masking and fails binding. A missing relocation, changed
opcode, short FDE and widening the account by eight bytes fail. Removing
PhantomPinned leaves this worker equal, so pinning is indeterminate here.

The measured closure captures and drop order are a model. The request
and account destructors are opaque, the release and lock helpers remain
boundaries, and the inlining settings are one sufficient configuration.
This does not establish arbitrary cancellation timing, execution results,
allocator internals, full vtable or component identity. Next compare the
474-byte request drop at 0x2ac0c20 under the same partitioning.
