# RE-008 #3926 · Recursive sorting of vote addresses

Consensus and rust-core, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 294d58af86aff0e3dbc52180d311a7497e36e01f. MIT packet, sysroot
MIT OR Apache-2.0. Static comparison and synthetic host tests only.

## Reproduce

From repository root with work/ present

```sh
p=research/work-items/RE-008-node115-checked-selected-fold/vote-pivot
python3 "$p/replay.py" >work/pivot3926.log
diff -u "$p/offline.log" work/pivot3926.log
sha256sum -c "$p/MANIFEST.sha256"
```

Uses Python 3.12.3, binutils 2.42 and rustc 1.95.0. Direct rustc,
edition 2024, optimized PIC with overflow checks, ThinLTO import
limit 70 and the vote-growth allocator harness. Sixteen codegen
units replace five in both compilations. No Cargo resolution.

## Evidence and implementation

Change types: non-ui

Proof of change: vote-sort retained a mismatch at quicksort +0xda
and a short drift (1747 bytes). Its local median was 203 bytes.
In this partition the median has external linkage across codegen
units. At ELF VA 0x42e7f4f length >=64 branches to 0x42e7fb0,
which forwards argument five in r8 and calls 0x435cfa0 at
0x42e7fc1. The sign branch at 0x42e7f89 now has displacement
0x3e. The median preserves r8 across three recursive calls
(0x435cfeb, 0x435d005, 0x435d023). For valid slice lengths,
the next stride is the current stride divided by eight, with
samples offset by 0, 80 and 140 times that new stride in bytes.
The sign tests use 20-byte memcmp results via 0x64dfb50.

Runtime logs: [offline.log](offline.log) records complete FDE ranges,
raw source and target bytes, input hashes, import and RELATIVE records.
Text offsets subtract 4096 from VA. Resolve each four-byte field as
destination minus field VA minus four. No remaining masks. Direct
symbol equality binds both directions of the quicksort/drift cycle.
GOT 0x64e9cb0 binds four drift calls and quicksort recursion to the
same emitted quicksort. The collector uses 0x64e9420 for sort entry.

| VA | raw equal | outside fields | resolved |
|---|---:|---:|---:|
|0x435cfa0|204|204|224/224|
|0x42e7eb0|1401|1399|1463/1463|
|0x3e33fd0|1719|1719|1763/1763|

Test results: two identical objects. Including the four rechecked
vote-sort bodies, 6210/6210 bytes after resolving 60 fields.
All entry and field bit flips rejected. Six host tests passed.
Synthetic shared-prefix keys exercise lengths around 64, 512 and
4096, duplicates and ordering. No target execution or branch
coverage inferred from host tests.

## Limits and controller handoff

Refine node115-w4-thinlto-rust-core-435cfa0 and node115-coll-w12
entries 42e7eb0 and 3e33fd0 with this single vote build. No new
coverage or gate. Compiler partition provenance, imported bodies,
unwind data and full consensus identity remain open. Next compare
bulk_push at 0x3595c90, still 2121 versus 1713 bytes in this build.
