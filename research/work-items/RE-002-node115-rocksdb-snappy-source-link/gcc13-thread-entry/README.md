# RE-002 #11391 · Linux CRT relaxation and Rust startup callback folding

Foundation and node runtime. Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base edf1bb102f6f6bf5844cbe800bd13008def37103.

## Reproduce

From root with the node FDE index and sibling gcc13-thread-arrays inputs

    d=research/work-items/RE-002-node115-rocksdb-snappy-source-link/gcc13-thread-entry
    python3 -B "$d/replay.py" > work/entry91
    cmp work/entry91 "$d/results.txt"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Reuse that packet's direct rustc -O build of an empty main, Linux
start files, GCC thread probe and libstdc++. Each variant adds one
-Wl option to the same link. Input hashes, tool versions, full candidate
ELF hashes and raw selected bodies are in results.txt. Static only.

## Evidence

The prior glibc-startup and crt-plt-source-link work established the
entry and main anchor. Here the complete mixed link follows both sides
through the startup callback table. All addresses are ELF VAs. Target
bounds use the seven FDE rows in the log and candidate sizes use nm -S.

| Function | Target | Default raw equal | Placed | disp32 offsets |
|---|---|---:|---:|---|
| Scrt1 entry | 0x1419300 | 30/38 | 38 | 27,33 |
| main adapter | 0x2cef8f0 | 28/39 | 39 | 10,21,33 |
| first callback | 0x292e230 | 9/13 | 13 | 5 |
| shared callback | 0x292c5c0 | 10/13 | 13 | 5 |
| short backtrace | 0x2c7bb70 | 5/5 | 5 | none |

Placement re-encodes only the listed fields from decoded target edges.
Changing each destination by one bit separately breaks equality. No
opcode masks. The entry uses LEA for main and calls via GLOB_DAT
0x64df458 (__libc_start_main@GLIBC_2.34). With --no-relax the
Scrt1.o R_X86_64_REX_GOTPCRELX load stays MOV through a RELATIVE
cell at 0x53568. That path fails before placement.

The adapter places the app pointer on the stack and passes its address
and the table at 0x6440b48. Its indirect call through 0x64e6c30
resolves to 0x5c99970. All 48 table bytes agree including the zero
drop word, size and alignment 8 and three file zeros. The last three
RELATIVE addends select two destinations in A,B,B order. Both load
the function pointer and call 0x2c7bb70, which calls through RDI.
The candidate symbols identify A as the FnOnce vtable shim and B as
the lang_start closure. This refines the ambiguous identical instruction
patterns behind both alt-seq-tuples-w2 closure labels. Treat these as
inferred roles from slot order, without asserting original symbol names.

## Results and limitations

--icf=all collapses the three slots to one address. The replay skips
credit for the absent second destination. --icf=safe and default
produce identical whole candidate hashes and preserve both destinations.
Thus this link distinguishes aggressive folding and disabled relaxation
from default. Other object partitions or linker scripts remain possible.

The candidate app is 1 byte versus 63 at 0x2cd8370 and the inferred
lang_start_internal is 1739 versus 1749 bytes. Neither is credited.
No runtime behavior, full ELF, gate or new registration claimed. The
five-byte helper already has a runtime-low-start-callback record.
Next isolate the ten-byte runtime extent difference using paired std
builds and compare the indirect callback invocation in that function.
