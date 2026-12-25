# RE-002 #11391 · Does the version_builder worker retain C++ RTTI?

Foundation, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e2b1e577a8036603d0353d387cc27fbce35024a2. Static analysis only.

## Reproduce

From the repository root with make fde-index outputs, Python 3.12, Ubuntu
GCC 13.3 and binutils 2.42 run

    d=research/work-items/RE-002-node115-rocksdb-snappy-source-link/gcc13-thread-rtti
    python3 "$d/replay.py" > work/thread91.log
    cmp work/thread91.log "$d/results.txt"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Two builds reproduced the log. Replay imports comparison routines from
gcc13-options-cleanup, whose probe hash appears first. The MIT thread probe
instantiates the libstdc++ thread state from the version_builder.o symbol
using installed headers under existing terms. Both builds use -std=c++17
-O3 -fPIC -ffunction-sections. No executable is produced or run.

## Evidence and comparison

Unlike the db_options callback copies, this probe distinguishes -fno-rtti
through data alone. Both configurations have identical unlinked methods
and text fixups. Disabling RTTI drops the name and typeinfo sections and
leaves just three vtable fixups. The target has four. Zero-filled file
contents alone would miss the difference.

LoadTableHandlers at 0x5f49170 (full parent hash checked) loads 0x64cccb8
at 0x5f494bd, adds 16 at 0x5f494d0 and stores the address point at
0x5f494dc. Slot +8 of the table references 0x64ccc50, whose single-base
typeinfo references the unique 71-byte name at 0x971020, the ABI typeinfo
vtable plus 16 and the external std::thread::_State typeinfo.

| vtable offset | method | VA range, exclusive end | FDE | LSDA |
|---|---|---|---|---|
| 16 | D1 alias of D2 | 0x5f44f00..0x5f44f36 | 0x13ee9d0 | 0x415f7e |
| 24 | D0 | 0x5f451c0..0x5f45203 | 0x13ee9f0 | 0x415f82 |
| 32 | _M_run | 0x5f44f40..0x5f44f5e | 0x1002c6c | absent |

The destructors conditionally invoke the manager at object +24, then
reach the base destructor. D0 also reaches sized delete. _M_run tests
+24, branches to bad_function_call if empty, otherwise tail-dispatches
through +32 with the payload at +8. Runtime callback targets are unknown.

At fixed placements replay relaxes GCC GOT loads to LEA, resolves PLT32
against named jump slots and places frame PC, CIE and LSDA fields. It
constructs seven complete ELF64 RELA records from GCC references, layout
and target dynamic symbol indices. Five local references become RELATIVE.
The two imports preserve symbolic addends. File offsets subtract 4096 for
code and PLT, 8192 for data.rel.ro and zero elsewhere. Log pairs give
built and target hex with independent bit-flip controls. No masks.

## Results and limits

Controller candidates pending deduplication are 168 RELA bytes, 84 FDE
bytes and eight LSDA bytes. The 151 method bytes, name and 64 zero-filled
data bytes overlap parent and rocksdb-snappy-text-tail comparisons.
No new text or gate requested. This supports RTTI in the selected state
definition only. COMDAT selection can conceal mixed settings. Next compare
a second thread specialization from a different unit against the same
base type and inspect which definitions survive the integrated link.
