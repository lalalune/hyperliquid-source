# RE-010 #3919 Funding scratch lifetime and second tree level

Exchange. Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Base and reference 94c4792b1e1924a621ab2ca757cf2a8b7e2e8b71.

## Reproduce

From root on Linux with cached locked crates

    p=research/work-items/RE-010-node115-exchange-funding/key-scratch
    for i in d e; do
        bash "$p/run.sh" work/i3919/scratch-$i >work/i3919/check-$i
        cmp "$p/offline.log" work/i3919/check-$i
    done
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: key-collector reached 23 keys and one internal
level. Interpret the caller instructions at linked ELF VA
[0x54b79ee,0x54b7a0d) and [0x2be0c1e,0x2be0c3d) including calls.
Supply the key-vector tag-2 iterator at RSP+0x60, split halfway
across two noncontiguous slices of sorted 16-byte rows. Both layouts
reach 0x4f3a3e0 via slot 0x64e4e30. The actual drift call at
0x4f3a488 passes R8=1 through 64 retained references, then zero.
The compare at 0x4f3a416 selects stack capacity 512 through 512.
At 513 the allocation is 4104 bytes, distinct from the growing
vector's 8192 bytes. The call at 0x4f3a4a2 releases scratch with
size 4104 and flags zero before the builder. Null instead reaches
0x141e264 via 0x4f3a4c1 with (8,4104). No builder on that path.

At 143 retained keys both builders produce 13 nodes of height at
most one. At 144 they produce 16 nodes with root height two.
Mode 2 excludes 125 and 135, shifting the observed input boundaries
to 146 and 515. Check node widths, occupancy, parent addresses,
edge indices, exact borrowed pointer sequence, vector release
and destruction of all reachable nodes by the caller.

Runtime logs: offline.log retains FDEs, bytes, toolchain, all path
events and paired output digests. run.sh saves full trace, target
and actual rows in each build directory. Static interpretation only.
Model malloc, sized release, successful reserve by in-place doubling,
and small moves as in auxiliary-set. Exercise actual drift instructions
on ordered inputs. No captured execution.

Test results: two identical runs with 13 release tests each. Compare
56 successful ordered outputs to the locked funding-read-reset
Sampling::select_auxiliary via auxiliary-set/compare.rs and check
eight null scratch paths. Four single-byte changes to drift mode,
stack cutoff, release cutoff and error alignment all change traces
while leaving the returned key lists unchanged. Assignment base
2aa21596ce failed make verify on the existing perp_trade_limits.rs
digest and make catalogue-check on stale research/catalogue/components.json.

## Limits

The synthetic iterator tests the ABI. No claim that the production
caller constructs large deques. Rust compares key outputs and borrowing,
not allocation traces. No new byte registration, masks or gate.
Reserve failures, exception handling, complete map provenance and
exchange identity remain open. Next verify the unwind table landing
pads for interrupted sort and the collector's vector cleanup.
