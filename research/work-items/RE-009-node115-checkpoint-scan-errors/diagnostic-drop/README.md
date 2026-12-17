# RE-009 #3910 checkpoint diagnostic destruction

Storage, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 5b0a2508d7fa277614d0b567f44ec5252151d10a. Static ELF VAs.
Scope is error construction in the two selectors traced in ../inline-scan-pairs.

## Evidence

Change types: non-ui

Proof of change: The two unequal callees previously stopped the comparison.
At 0x2a020b0 and 0x4ece2a0 the allocation error call at +134 has an LSDA
cleanup at +142. Its drop call at +148 has a second landing pad at +161
calling through 0x64df4c0. The ordinary resume call is at +156. See
../verify_scan.py for the existing allocator and panic slot identifications.

The 159-byte drop at 0x29e1900 tests +8 for 2, then +48 for states
0 or 3 (drop vector and release capacity times 56), 2 (skip), or other
(panic). The 90-byte drop at 0x4e4e1f0 delegates that second test to
0x582ae20 with base advanced by 16. Both panic references carry 0x79,
the same 60 bytes and futex.rs line 91 column 18. Both outer drops test
capacity at +56 and release +64 on normal and exceptional exits. The
exception edges differ. The first covers the panic call directly, the
second covers the delegated drop, whose two frame loops also have
separate cleanup pads. Backtrace and String ownership are inferred from
the layout, source locations and dependency matches.

Runtime logs: [Full disassembly, tables and controls](offline.log) for five
complete FDEs. The existing linked vector and frame drops compare raw
equal. The registered LazyLock candidate retains 297/316 equal bytes.
All 19 differences lie in six recorded rel32 fields. Four resolve to the
verified frame drop and two to the checked panic data. This validates
target destinations without claiming independent address prediction.

Test results: PASS on Linux x86-64 with Python and Capstone versions in log.
From repository root run

    q=research/work-items/RE-009-node115-checkpoint-scan-errors/diagnostic-drop
    python3 -B "$q/drop.py" | diff -u "$q/offline.log" -
    (cd "$q" && sha256sum -c MANIFEST.sha256)

Six LSDA, five edge and four slot mutations rejected. No captured execution,
new compiled window, full gate or transitive equivalence claim. The two
outer bodies lack source comparisons here. Next compare the enclosing
constructors against the compiled checkpoint crate.
