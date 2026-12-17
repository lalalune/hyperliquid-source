# RE-002 #3929 · Where do the three listener timer polls diverge?

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation and RR-04. Static snapshot at
`76d655fe27adba72335ed84474ba5d522ab3248b`. [The cohort](extents.tsv)
freezes the 32 unequal extents from byte-coverage.json at that revision.
Addresses are ELF VAs. Site, instruction and landing offsets are relative
to the owning FDE. Source offsets count decoded object bytes.

## Evidence

Change types: non-ui

Proof of change: [The bind comparison](../RE-012-node115-listen-bind/README.md)
left three unequal timer polls. [Replay](replay.py) isolates the first
difference outside the original four-byte PC32, PLT32 and GOTPCREL fields
and follows all 25 native landing pads to their terminal calls.

| Poll VA | Native / archived bytes | LSDA | First differing byte | Jump destination, native / archived |
| --- | ---: | --- | --- | --- |
| 0x2a90a50 | 955 / 953 | 0x255d04 | +0x373 | +0x393 / +0x397 |
| 0x2c7f360 | 955 / 953 | 0x2708b4 | +0x373 | +0x393 / +0x397 |
| 0x5a2f760 | 784 / 772 | 0x3e3eac | +0x2d9 | +0x2fe / +0x2f8 |

Both inline polls branch at +0x372 after calling the timer entry drop
at +0x36d. Two separate landing pads at +0x37a and +0x37c jump to
+0x37e. The latter short jump has zero displacement. It is the landing
address for [0x1f5, 0x207), including the call at +0x201. Removing it
as padding would lose the recorded entry. Both paths save RAX in R15,
write 2 through R13, call the inner delay drop, write 2 at RBX+0x90
and resume with the original exception. The +0x383 path skips the R13
store. The +0x388 path first cancels Sleep.

The separate poll branches at +0x2d8. Its zero-displacement jump at
+0x2e2 is the pad for [0x184, 0x196). The target has two sequences
writing 2 at RBX+0x78 and calling _Unwind_Resume, at +0x2e7 and +0x2fe.
The archived Rust section has one such store at +0x2f8. These are
differences in cleanup layout. The archived bytes alone leave the source
LSDA and the cause of the compiler's block sharing unresolved.

## Calls and exception metadata across the cohort

[Records](records.json) preserve full target hashes, native call sites and
edges, and the archived timer suffix disassembly. Replay checks all 32
complete FDEs (59,289 bytes), the 50,316 archived rebuild bytes by
per-body hash and all decoded instruction boundaries. It uses the
[existing LSDA reader](../RE-002-node115-elf-relro-lsda/census.py).
29 FDEs reference 532 site ranges with 371 distinct (FDE, pad) pairs.
Of 1,066 call instructions, 418 have cleanup only, 122 have actions,
415 have an explicit zero pad and 111 lie outside the listed sites.
All 112 action-bearing ranges have filter -1 and lead to 92 distinct
pads calling GOT 0x64df4c0. Its RELATIVE destination 0x1680cab loads
the 36-byte destructor panic literal at 0x46e9bd.

| Call resolution | Instructions |
| --- | ---: |
| Direct or RELATIVE to 352 distinct exact FDE starts | 948 |
| _Unwind_Resume via PLT 0x63f0a50 | 47 |
| memcpy / memcmp / close via GLOB_DAT | 44 / 3 / 4 |
| Unresolved indirect through [rax] | 20 |

The 51 GLOB_DAT calls include 27 via preserved registers. For example,
both calls through RBP at 0x2a8ab70 +0xb1 and +0x1a3 reach the memcmp
load at +0x58 via 0x64dfb50. Following linear instruction order would
pick an unrelated RBP write at +0x11b for the second call. The register
analysis assumes the SysV ABI and follows decoded direct branches and
fallthrough only. It excludes computed jump targets and exception edges.
The method cannot prove all runtime paths. Call rows encode offset, route
(direct, GOT VA, register/load offset/GOT VA or dynamic), destination,
and either null or [pad, action, filters]. Site rows encode start, length,
pad, action and signed filters.

Test results: [Offline log](offline.log) includes the complete replay and
eleven tests. Controls cover malformed site bounds, jumps into instructions,
cleanup loops, ambiguous register definitions, corrupt code and bad masks.

Runtime logs: [Linux x86-64, Python 3.12.3, Capstone 5.0.7](offline.log).
No captured execution. No new Rust build is claimed. The locked offline
timer rebuild lacked tikv-jemallocator in the local registry. No equal
extent, aligned credit, runtime behavior or acceptance gate is claimed.
Next compare the three object LSDAs from a fresh locked ThinLTO build
against these native landing sites.

## Replay from the repository root

```bash
p=research/work-items/RE-002-node115-elf-poll-unwind
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py"
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_elf_poll_unwind_115.py tests/test_elf_relro_lsda_115.py tests/test_elf_serde_identifiers_115.py
```

The optional --write argument regenerates records.json. The frozen
extent list keeps the original negative results replayable after future
registry changes.
