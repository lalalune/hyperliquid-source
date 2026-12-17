# RE-009 #3910 storage • checkpoint marker loop and shared arguments

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base db777fb611392d7942903583920661eec56540ae. Static ELF VAs.

## Evidence

Change types: non-ui

Proof of change: The older scan.rs fixture had these checks. Production
discovery missed them. PR 11149 also identified this behavior but lacks
main's borrowed diagnostics. Both typed and rendered production scans now
check twice per failed pair before borrowing a rejected name and once on
nonempty return. DbHome passes OwnedDbDir's initializer through exact,
listing, latest and maintenance paths. Standalone discovery uses its own
instance of the base argument cache. See trace.log for 0x4468e30..0x44699c0,
five callers, all three state reads and slow-path returns. The parent decoder
checks the 0x4469329 rejection, 0x44693c9 store and 0x4469471 empty exit.
The state at 0x64f01d8 belongs to the cell with initializer 0x1568de0.
The identification as cached arguments follows the existing build-mode work.

Test results: 41 tests in each profile including counts 0,2,4,6,5,1 as
aliases and then EVM and global markers appear. Six altered displacements
rejected. With a synthetic malformed /cham/ argument the rebuilt database
previously returned normally in all cases. Now only rejected and successful
scans panic. Ordinary arguments pass in all cases. Replayed restore
publication (11 FDEs, 121 instruction and 14 data facts, 823 mutations)
before refreshing the live db_home.rs hash.

Runtime logs: before.log (base), after.log, tests.log and trace.log.
From repository root use this packet's cases.sh on both revisions.
Only synthetic offline Rust runs. Cargo locks unchanged.

```sh
q=research/work-items/RE-009-node115-checkpoint-scan-errors/scan-once
python3 -B "$q/trace.py" | diff "$q/trace.log" -
bash "$q/cases.sh" | diff "$q/after.log" -
bash "$q/test.sh"
python3 -B research/work-items/RE-009-node115-restore-publication-staging/verify.py
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

No compiled match, transitive Once closure or gate requested. Next connect
the two metadata reads inside both predicates to these same callers.
