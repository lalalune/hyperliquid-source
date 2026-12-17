# RE-009 #3910 ordered checkpoint retention paths

Storage, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9c844f7e82bbbb3e6ad46d2692048912921e2c08. Linked ELF VAs.

## Evidence

Change types: non-ui

Proof of change: The parent established row multiplicity for an ascending
height report. The new node115-db db_home::checkpoint_removal_paths
returns the owned paths in visit order. The caller at 0x38c51f0 bypasses
sorting below two rows and passes prefix length one at 0x38c55eb for
2 through 20. At 0x436cbeb the preceding unsigned height at stride 32
is compared with the next +24 field. Greater or equal skips insertion.
The backward loop continues only for strictly smaller predecessors.
For 21 or more, slot 0x64e9268 selects registered driftsort 0x36f2690.
Stable descending order on that route is inferred from the shared sort
dispatch and the descending scan input. Its inner comparisons remain open.

The collector 0x3d5dab0 calls 0x37c1330. Zero keep enters directly at
0x37c140a. Otherwise it skips up to keep minus one rows and consumes
one more if available. The loop at 0x37c1420 copies the leading 24 bytes
of each remaining 32-byte row in order. Ordinary owned paths exclude the
signed-minimum sentinel. Even a path in the kept prefix can recur later.

## Reproduce

Test results: Run at repository root with offline Cargo dependencies.

```sh
q=research/work-items/RE-009-node115-retention-row-count/ordered-tail
bash "$q/replay.sh" > work/tail.log
cmp "$q/offline.log" work/tail.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: offline.log includes flags via replay.sh, versions, selected
instructions decoded from full hashed FDEs and two release tests including
zero, maximum keep, unsigned extremes, ties and 20/21 rows. Static target
only. Each locked rustc build follows the storage caller's PLT32 edge to
its own core FUNC. Both match all 178 bytes, without masks or relocations.
One bit flipped independently at every byte fails equality. body.json
proposes this rust-core dependency at 0x436cb90 with decoded offset zero
in compiler.hex. No caller or large-sort byte credit, filesystem effects
or full gate. Next connect the scan result to per-path directory rechecks.
