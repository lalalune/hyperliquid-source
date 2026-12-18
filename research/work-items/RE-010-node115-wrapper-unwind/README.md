# RE-010 #3924 · Unwind paths of 180 action-dispatch wrappers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit 5b162ccf9b. All target addresses are ELF VAs. Static only.

Do the Rust wrappers reproduce the node's exception tables, including
which collection gets dropped if an admission call unwinds? The five
[timed and recording builds](../RE-010-node115-timed-recording-account-wrappers-wave1/README.md)
already compare text and bind calls. This packet compares their frame
records and follows the exceptional edges for both layouts. The 105
starts in [dispatch-unwind](../RE-010-node115-dispatch-unwind/records.json)
are disjoint from these 180.

## Evidence

[frames.json](frames.json) pairs each fresh rustc frame with the node FDE,
CIE and language-specific data area (LSDA). The target addresses of those
records are in original.fde, cie_va and lsda_va. Each text range runs from
va to va + original.range, end exclusive. The copy and index identify the
caller arm in [entries.tsv](../RE-010-node115-action-entry-inventory/entries.tsv).
Each edges row gives the protected call offset, destination VA, landing
offset, drop call offset, drop destination VA, secondary landing offset
and resume call offset. All offsets are relative to va.

* All 180 have a protected E8 to 0x5551140. The landing saves RAX in RBX
  (48 89 c3). The next call-site range covers a drop at 0x524d480.
* Both copies of indices 7, 10, 13, 32, 42, 43, 44, 48, 51, 59, 79,
  82, 88 and 90 have a second protected call to 0x51d26b0. This has
  its own cleanup landing. Only index 10 uses 0x51b1980 for that drop.
  The other 26 instances use 0x524d480.
* A successful cleanup reaches 48 89 df and a call to 0x63f0a50
  (_Unwind_Resume in the compiler). An exception from the drop instead
  reaches an FF 15 through 0x64df4c0 → 0x1680cab (panic_in_cleanup).
  Both layouts encode action 1 with filter -1 for the drop, with no
  type pointers. The names check1, insert_key and BTreeMap drop are
  inferred from compiler symbols. The different drop address by itself
  does not establish a different source type.

For example, 0x5507b80 has FDE 0x1355fe4 and LSDA 0x3aed04.
The protected interval [1418,1444) ends with the call at +1439. Its
landing at +1956 leads to the drop at +1967, resume at +1975 or panic
at +1980. In 0x54f9050 and 0x5508350 the insert at +1459 lands at
+2043 with the distinct drop at +2051. The check at +1516 lands at
+2019 and drops at +2030. The two paths join before resume at +2059.

## Implementation and comparison

[replay.py](replay.py) runs the original offline wave 1–5 build_all
functions and reads the native objects before their temporary directories
close. Wave 2 includes rust-lld ThinLTO output. Matching requires symbol
and exact compiler body hash, the archived concatenated body hash, identical
target body hash and full extent, and equality outside object relocations.
The wave verifiers check the individual fields and destinations. No new
code normalization or window registration. Each verifier and its records.json
in RE-010-node115-timed-recording-account-wrappers-wave1 and
RE-010-node115-timed-recording-wrappers-wave2 through wave5 specify
the Rust edits, locked inputs, flags, symbols and masks.

[unwind_compare_115.py](../../../tools/unwind_compare_115.py) resolves
pointer fields by referent, including the shared personality identified
at 0x5cad7b0. It compares the remaining CIE bytes, frame ranges,
call frame programs and LSDA bytes. All 180 tables agree, with 956
call-site rows and 6,996 bytes across 180 addresses. Of these tables,
59 have distinct contents. There are 128 distinct unplaced Rust bodies
for 180 nonoverlapping text intervals spanning 371,988 bytes in total.

175 frames agree including padding. The compiled programs for 0x54fc190,
0x5514d40, 0x5520ca0, 0x553f3d0 and 0x554ba70 have four additional
trailing DW_CFA_nop bytes (72 versus 68). These are the only differences
after pointer resolution. The checker permits only this direction and
length of padding. It rejects first-byte changes to each CIE, frame program
and LSDA, redirects of each protected drop and one-byte shifts in all 208
cleanup landings. [offline.log](offline.log) records the totals by wave.

## Reproduce

From repository root on Linux x86-64 with Python 3.12, rustc 1.95.0,
its bundled rust-lld, the locked offline Cargo dependencies and the pinned
ELF. Only the independent build and analysis tools run. The first command
writes the comparison and the second checks it against a new build.

~~~sh
p=research/work-items/RE-010-node115-wrapper-unwind
python3 -B "$p/replay.py" --write >work/wrappers-first.log
python3 -B "$p/replay.py" >work/wrappers-second.log
cmp work/wrappers-first.log work/wrappers-second.log
cmp "$p/offline.log" work/wrappers-second.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_action_dispatch_unwind_115 tests.test_unwind_comparison_115 tests.test_action_entry_inventory_115
make verify catalogue-check
~~~

This excludes arms 11 and 24, central wrappers, helper implementations,
data and vtable layout, raw linked pointer bytes and whole-section
identity. No gate change. Next determine whether the five padded
functions can share the target's object ordering in an integrated build.
