# RE-001 #3929 · Paired spot record filtering

Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 2911f2cf6a. Exchange allocation. Which vector and fields reach
0x44da740, and what does 0x3d97650 do with them?

## Evidence

ELF VAs. Both complete FDEs have empty S3 attribution. The
[ownership analysis](../RE-011-node115-evm-function-ownership)
placed the callers with assets from location records. They each
reference books.rs 19:47 and spot_meta.rs 119:33. Those references
alone leave the wrapper's owner ambiguous.

The [paired operation](../RE-010-node115-exchange-spot-paired-plan)
and [record clear](../RE-010-i3919-exchange-record-clear) supply a more
specific witness. On alternate paths the same stack address goes to
the clear function and to the wrapper via RELATIVE slot 0x64e7ad0.
Both clear bodies zero the length and advance by 712. The adjacent
book slot update reuses the same key. The checker decodes from each
parent FDE start and records raw contexts in [census.json](census.json).

| Caller | Stack offset | Clear target | Filter call site | Book target |
|---|---|---|---|---|
| 0x2c22790 | 0x4b8 | 0x241b0a0 | 0x2c2441a | 0x23ddcc0 |
| 0x55556a0 | 0x468 | 0x593d760 | 0x5557168 | 0x58ec480 |
| 0x55581e0 | 0x468 | 0x593d760 | 0x5559ca8 | 0x58ec480 |

This ties the wrapper to the exchange record vector shared with
clear. The allocation is inferred from that use. Original module,
nominal types and the business meaning of the two flags remain open.

0x44da740..0x44da780 takes the vector in RDI and captures addresses
of the key, condition and floating value in that order. Callers set
DL with SETNE. In 0x3d97650..0x3d9788c outer tag 3 selects a nested
case. Inner 2 is skipped. Inner 1 uses a base of row +8 and a flag at
row +0x129. Inner 0 uses row +16 and a flag at row +0x110. The two
paths compare the key at base +0x70. A match writes the new value at
base +0x88 unless the captured condition is set and the flag is zero.
That case removes the row. The loop scans until the first removal,
then compacts survivors with 712-byte copies. Cleanup uses memmove.

## Comparison and limitations

[filter.rs](filter.rs) is a layout probe with Vec::retain_mut.
The outer niche follows the [exchange record model](../RE-010-i3919-exchange-flush-records).
Other variants, the trapping drop hook and cold hint provide compilation
context only. Two builds agree. One registered STT_FUNC, 60/64 raw
bytes, 60/60 outside its single PLT32 field at +55 with addend -4.
The compiler names retain_mut for this closure. The target calls
0x3d97650. CIE and call frame program agree and there is no LSDA.
A one-byte shift and a low-bit flip per byte fail either stable
comparison or the separate destination check.

The 572-byte helper has the same length but fails byte comparison and
has different LSDA call-site ranges. For diagnosis only, remove NOPs
and AX self exchanges, express branches as instruction indices, and
check calls separately. Of 136 instructions, two conditional pairs
differ. After excluding 2, the probe tests zero and jumps on equality
where the target compares 1 and jumps on inequality. They agree for
the remaining valid values 0 and 1. The two row drops call 0x3d84b60
(1096 versus 1045 bytes), the copy calls use memcpy and memmove at
0x64df508 and 0x64df568 and unwind resumes at 0x63f0a50. No loop,
destructor, data, vtable, link or gate credit. Next recover the inner
variant representation that reproduces both branch choices.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0 (59807616e).
Sysroot only. No Cargo dependencies. ThinLTO, 16 units, checked
overflow, no-op linker. Neither probe nor captured executable runs.

```bash
p=research/work-items/RE-001-node115-spot-record-filter
bash "$p/build.sh" work/filter-a
bash "$p/build.sh" work/filter-b
python3 -B "$p/census.py" work/filter-a work/filter-b > work/filter.log
cmp "$p/offline.log" work/filter.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Append --write to the census command to regenerate the packet and
--register to register.py to install its delta before make catalogue.
