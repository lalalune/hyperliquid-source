# RE-001 #3929 · Does the scheduler release preserve destruction order on unwind?

Foundation and node-runtime, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 53441b7786d6b45441e7fad743d0c30e1d960b20.

## Replay

From repository root on Linux x86-64 with rustc 1.95.0, readelf 2.42,
Python 3.12, Capstone 5.0.7 and pyelftools 0.33.

```sh
d=research/work-items/RE-001-node115-entry-start/scheduler-owner-5ce86d0
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 "$d/replay.py" >/tmp/owner.log && diff -u "$d/offline.txt" /tmp/owner.log
```

Replays [scheduler pair](../scheduler-hooks-5ce8130/README.md), including
FDE limits, full disassembly and the caller at 0x15e4eb5. The prior
log digest binds those records. Static target reads only. Two identical
rustc --edition=2021 --crate-type=cdylib -O --emit=obj builds of
owner.rs and one rustc --edition=2021 --test synthetic executable.
No additional crates. Object hash, raw comparisons, edges and exception
tables are in offline.txt.

## Observations and reconstruction

The earlier pair comparison left the enclosing destruction order untested.
The scheduler reads capacity +728 and skips zero and 2^63 before freeing
+736. The second buffer at +368 uses +376 times 24. Both use flags 0.
The ordered releases at +256, +576, +568, +512 and +528 precede the
weak decrement at +8. Both normal and exceptional final weak paths pass
size 768 and flags 7 through 0x64df4a0. The all-ones comparison guards
only the weak step. It cannot validate the earlier allocation reads.

The independent model uses reverse local destruction and a guard for
remaining pair work. On normal return it disarms the guard and drops
the pair inline. On unwind the outlined call takes allocation+512.
A failed fourth release runs only the fifth. A failed fifth still runs
the weak step. Nested throws during cleanup route to 0x64df4c0.
The final unwind resumes via 0x63f0a50.

| Complete FDE VA | Raw bytes equal | Placed | LSDA VA and equality |
|---|---:|---:|---|
| 0x5ce86d0..0x5ce8855 | 337/389 | 389/389 | 0x403478 56/56 |
| 0x5ce8130..0x5ce81a6 | 103/118 | 118/118 | 0x403400 28/28 |

16 and 5 compiler relocation fields respectively, zero masks. All
507 code and 84 table single-bit changes rejected. The unrestricted
capacity probe produced 392 bytes with a doubled-value test. Assuming
the non-sentinel capacity fits isize reproduced the negation and both
branches. This Rust precondition excludes invalid oversized allocations.
The 24 synthetic runs combine success and five single panic points
with four layouts covering zero, absent, ordinary and maximum valid
capacity values plus retained and final weak counts. Recording stubs
check order, sizes, flags and counts without allocating the buffers.

## Limits

Direct calls to first and second are assigned observed targets
0x5ce7e50 and 0x5ce7f40. Their probe wrappers represent call boundaries.
Their bodies and the mandatory release at 0x5ce8b70 remain outside
this comparison. The pair callee is independently matched in the same
object. Release/acquire ordering, valid live fields and type names are
model assumptions. No original linker graph, runtime equivalence or
concurrency proof. Both ranges already have scheduler-link comparisons.
Recommend annotating existing windows with exception-table and caller
evidence only. No new window or gate. Next trace the mandatory +568
release through 0x64e17e0 to its first nested destructor.
