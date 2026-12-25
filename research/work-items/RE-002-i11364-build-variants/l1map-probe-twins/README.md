# RE-002 #11364 · Which probe does each read loop call?

Foundation, Linux x86-64 node #115. Static ELF VAs, decimal offsets.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Analysis base ea9e2be5a964de15902aa66cb2ff15a9276ae551.
Replayed on 5d03a0f86decf0febbbf37aeb147395414aaf0b4.

## Reproduce

Reuse the saved objects from [both locked builds](../l1map-hook-env/README.md#reproduce)
or rebuild as there with rustc 1.95.0 (59807616e). From root with Python
3.12.3 and Capstone 5.0.7, use the peer std/alloc definitions in
preference to visitor std/core by symbol, as in grow.py.

~~~sh
b=research/work-items/RE-002-i11364-build-variants/l1map-probe-twins
python3 -B "$b/probes.py" >work/i11364/probes.check
cmp work/i11364/probes.check "$b/probes.log"
(cd "$b" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Proof of change: The [reserve scan](../l1map-adapter-reserve/reserve.log) missed two 321-byte bodies. With rsc_g_std both bind to one FileDesc probe definition. Compare six incoming call sites and the three outgoing error-drop edges.
- Runtime logs: [Offline replay](probes.log) includes object hashes, symbol choices, raw code, CIE/FDE, lookup rows, LSDA, filters, disassembly, relocation fields and redirected calls.
- Test results: Nine complete normalized matches, none raw, 2814 fixed bytes of 3034. One LSDA. Reject truncation and bit flips at each fixed byte and LSDA byte. Reject shifted location data. Four altered caller displacements retain masked equality.

## Observations and interpretation

0x5c75580 calls 0x5c7f8e0 twice. The 707-byte caller remains unbound.
0x5c75850 calls the File probe at 0x5c7fa30 twice. FileDesc read_to_end
at 0x5c82d70 calls 0x5c7fb80 at +58 and +147. Redirecting either of
these last calls to 0x5c7f8e0 preserves even the candidate symbol.
All three loops also call finish_grow at 0x5c8b9f0 directly, matching
the destination reached through reserve inside each probe.
The two FileDesc placements have distinct FDEs and identical resolved
edge maps. Preserve the actual destination for each call. This does
not establish unique source ownership of either twin.

Mask four bytes per relocation. Resolve relative fields from field end
(addend -4), dereference known GOT slots and retain unresolved import
slots. Compare relative unwind pointers by referent. All three probes
reference the same std/src/io/mod.rs location at line 434 column 49,
including the relocated path pointer at 0x64c3018. None has a local LSDA.
Each calls 0x5c74b90 at +210. There, the indirect destructor at +65
returns at +67. PC minus one selects [62,67) and cleanup +135.
The following row selects no pad. The 38 bytes starting at +67 and
+138 agree exactly. Both paths skip the inner release on zero size,
then release 24 bytes. Cleanup calls _Unwind_Resume at +201.

## Limits

No captured execution, indirect destructor identity, complete import
resolution, whole-section equality or gate request. The three probe
VAs already have catalogue entries. Next compare the 707-byte caller
against additional std builds and test its argument passing at both calls.
