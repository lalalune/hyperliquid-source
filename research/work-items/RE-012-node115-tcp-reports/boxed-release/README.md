# RE-012 #3911 | Which allocation cleanup belongs to the TCP reporting tasks?

Transport, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base b7eab484b5533b3f52163de7391fbad06216a0da. Static ELF VAs.

## Evidence

- Change types: non-ui
- Test results: Two compiler objects agree under rustc 1.95.0 (59807616e), Python 3.12.3. All four shifted fields, 142 byte mutations and three duplicate substitutions rejected.
- Proof of change: [Records](results.json) connect two reporter cleanup sites to a previously registered representative Box<dyn Write> body and a new complete Box deallocation FDE. [Placed code](placed.hex) uses actual object relocations without masks.
- Runtime logs: [Offline replay](offline.log). Compile only, no captured execution.

## Reproduce

From root use the tcp-reports Cargo build in the
[getter replay](../../RE-012-node115-registry-keys/getter-placement/README.md#reproduce)
for both directories. This supplies the locked tikv-jemallocator 0.6.0 rlibs.
The script invokes rustc directly with edition 2021, -O and --emit=obj.

```bash
p=research/work-items/RE-012-node115-tcp-reports/boxed-release
python3 -B "$p/replay.py" work/g3911a work/g3911b >"$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Observations and registration

Traffic 0x4780a73 and LZ4 0x478348c load distinct task tables with
size 336 and alignment 8. Each passes the allocation in rdi and table
in rsi to 0x15dacd0. The optional destructor call uses table slot zero.
The landing pad at +77 calls 0x15e7680 then resumes unwinding.
The helper skips zero size and for these layouts supplies flags zero
to sdallocx via 0x64df4a0 → 0x635de30. Both code bodies have two
placement hits. Direct call displacements distinguish them.

| ELF VA | Offset | Raw | Placed | Same-size FDEs |
|---|---:|---:|---:|---:|
| 0x15dacd0 | 0 | 89/99 | 99/99 | 65 |
| 0x15e7680 | 99 | 39/43 | 43/43 | 422 |

Propose only [0x15e7680,0x15e76ab) as rust-alloc dependency.
The outer node115-rsc-15dacd0 is already placed. Erased Future is
inferred from poll tables. Code identity alone cannot identify the trait.
Exception metadata, destructor bodies and initializer extents remain
open. No gate change. Next isolate the shared pre-spawn Once shim.
