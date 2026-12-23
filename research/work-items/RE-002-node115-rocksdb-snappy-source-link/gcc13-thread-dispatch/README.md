# RE-002 #11391 · Which RocksDB thread dispatch states retain RTTI?

Foundation, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 251d5fc0f2cdf4ad5f8b80ab231734e3fd38665f. Offline only.

## Reproduce

From the root with make fde-index output, Ubuntu GCC 13.3, binutils 2.42
and Python 3.12.3 run

    d=research/work-items/RE-002-node115-rocksdb-snappy-source-link/gcc13-thread-dispatch
    python3 "$d/replay.py" > work/dispatch.log
    cmp work/dispatch.log "$d/results.txt"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Two runs yielded identical logs. The MIT probe instantiates installed
libstdc++ headers under their existing terms. The parent linked-comparison
provides the caller symbols and placements. The sibling gcc13-options-cleanup
replay supplies digest checks, ELF extraction and comparison helpers.
The first log line's source hash belongs to that helper's probe. The flags
line identifies this probe. No node execution or integrated link.

## Evidence

Previously gcc13-thread-rtti established only the std::function case.
These six other definitions have distinct mangled names. Each parent
caller body hash and relaxed vtable load displacement is checked.
Addresses below are hexadecimal VAs. Results include all method lengths,
raw bytes, dynamic references, caller snippets and FDE addresses.

| State | Caller start | Vtable | D1 | D0 | Run |
|---|---|---|---|---|---|
| CompactionJob | 5e037c0 | 64caba8 | 5df78e0 | 5df7900 | 5df76f0 |
| ErrorHandler | 5eac7a0 | 64cc138 | 5eab260 | 5eab280 | 5eab230 |
| Timer | 5f22020 | 64cc7d0 | 5f1f9a0 | 5f1f9c0 | 5f1f970 |
| DeleteScheduler | 602f030 | 64d1cb0 | 602eb10 | 602eb30 | 602eae0 |
| SstFileManagerImpl | 604a150 | 64d1e98 | 60499c0 | 60499e0 | 6049800 |
| BGThreadMetadata | 61d5020 | 64d7c80 | 61d3ce0 | 61d3d00 | 61d3cc0 |

## Implementation and comparison

C++17 -O3 -fPIC -ffunction-sections, varying only -fno-rtti. Both
produce identical method sections and fixups. Only the default supplies
all six +8 typeinfo references, names and single-inheritance descriptors.
Each descriptor refers to the same imported thread base and ABI vtable.
D1 aliases D2. D0 calls the base destructor and tail-jumps to sized delete
with sizes 40, 32 or 24. Four identical member invokers adjust the receiver
at +24 by the adjustment stored at +8 and test bit zero of the member pointer at +16 for virtual
dispatch. Compaction shifts these fields eight bytes and passes +8 as the
argument. The background state jumps through +16 with +8 as argument.

At fixed placements replay relaxes GOT loads, resolves PLT32 via checked
jump slots, writes PC and CIE references, and constructs all seven RELA
records per state from GCC fixups and symbol placements. No masks.
Subtract 4096 for text/PLT file offsets, 8192 for data.rel.ro and zero for
names, RELA and frames. Each raw pair has bit-flip rejection positions.

## Results and limitations

18/18 full FDE-bounded bodies (575 bytes), 408 frame bytes, 554 name bytes,
384 data bytes and 42/42 relocation records (1008 bytes) agree. Controller
candidates are the frames and RELA records pending deduplication. No new
text credit or gate. This establishes RTTI in six selected definitions.
Discarded COMDAT copies, other translation units and runtime member targets
remain unresolved. Next test whether linker folding preserves the four
equal member bodies at distinct addresses.
