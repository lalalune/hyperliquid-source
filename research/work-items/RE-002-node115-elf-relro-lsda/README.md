# RE-002 #3929 · RELRO dispatch slots and exception actions

Foundation / whole ELF, Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Snapshot `5e3b4b4258b72ab9f6ca2550d1ed480b9b34c51e`.
Which table slots are distinct and which exception actions are reachable
through FDE metadata? All addresses are ELF VAs.

## Evidence

Change types: non-ui

Proof of change: [Static replay](census.py) joins the 28,236 relocated
text slots to the full FDE table, scans the exception section independently
of FDE order and resolves signed action links and indirect type entries.
[Results](records.json) pin the slot and site streams by SHA-256. The
registry supplies only the live comparison status.

### Table boundaries

The [earlier audit](../RE-002-i3929-release-relro-vtable-unwind-audit/README.md)
counted 6,269 pointer occurrences. It continued method runs through the
next relocated drop address in 807 cases. For instance, the 24-byte,
alignment-8 candidate at 0x63f7ca8 points to 0x1466d60 and 0x1466350.
Slot 0x63f7cc8 points to 0x1466e20 and begins another header with size 16,
alignment 8 and method 0x1466360. The next header at 0x63f7ce8 shares
that drop address.

The two-pass scan first marks all headers, then stops each run at the
next header or non-code slot. It retains the earlier size bound below
2^30, power-of-two alignment through 4096, divisible size, unrelocated
size and alignment, and at least one relocated FDE after the header.
It also admits an unrelocated zero word in place of a drop pointer.

| Inferred slot role | Unique slots | Unmatched FDEs used only in this role |
| --- | ---: | ---: |
| Drop | 1,639 | 684 |
| Method after non-null drop | 3,823 | 1,269 |
| Method after null drop | 12,303 | 1,665 |
| Outside these runs | 10,471 | 1,322 |

Of 13,973 distinct destinations, 4,969 lacked complete aligned comparisons
at the snapshot. Another 27 unmatched destinations serve both method
classes and two serve a non-null drop table as a method and also occur
outside the runs. Structural candidates can include unrelated pointer
arrays or omit methods separated by data. The scan does not identify
concrete Rust traits or prove a destructor signature.

### Exception metadata

The FDE-driven [prior census](../RE-002-i3929-release-lsda-tdata-audit/README.md)
covered 52,682 tables and 400,843 call sites. A sequential parse using
omitted LPStart, omitted or indirect pcrel sdata4 TType and ULEB128 sites
recovers every referenced start and distinguishes additional records.

| Association | Records | Sites | Bytes including following zero padding |
| --- | ---: | ---: | ---: |
| FDE targeted from RELRO | 2,698 | 17,219 | 117,109 |
| Other FDE | 49,984 | 383,624 | 2,659,365 |
| No matching FDE pointer | 5,269 | 16,668 | 123,802 |

There are 223,638 distinct linked (FDE, nonzero landing pad) pairs.
At 0x42291c the LSDA for 0x60bedc0 (registered RocksDB OptionTypeInfo::Parse)
has 17 sites whose action chains reach the indirect type slot 0x64fee78,
bound by R_X86_64_64 to _ZTISt9exception. For example, relative range
[0xc2, 0xc7) has landing pad +0x7ed and action 3, whose zero filter links
back to filter 1. Four more sites use this type in unreferenced records
at 0x42b258 and 0x42b804. Filter 2 occurs only in unreferenced records.
An earlier example at 0x16c46c has five sites and no FDE owner.

Only action chains named by sites are followed. A -1 filter has an empty
specification list here. Zero gaps of up to three bytes are assigned to
the preceding record for accounting. Section-internal structure alone
leaves unreferenced records as candidates. Their original code ranges,
linker retention reason and execution remain unknown. No reconstructed
ELF, code credit or acceptance gate is claimed. Next, compare unreferenced
record spans with discarded input sections from a pinned linker build.

Test results: [Offline log](offline.log) includes static replay and four
tests for table boundaries, signed links, malformed encodings and full
stream hashes. No Rust component changed.

Runtime logs: [Command output](offline.log) records Python 3.12.3 on
Linux x86-64. No target execution or network access.

## Reproduce from repository root

```bash
q=research/work-items/RE-002-node115-elf-relro-lsda
(cd "$q" && sha256sum -c MANIFEST.sha256)
python3 -B "$q/census.py" --export
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_elf_relro_lsda_115.py
```

The export under work/RE-002-node115-elf-relro-lsda contains slots.tsv,
sites.tsv and the live unmatched.txt. Addresses, relative site offsets and
lengths are hexadecimal. Sizes, alignments, action indices and signed
filters are decimal. A zero FDE field denotes no owner. No instruction
bytes are masked. The export can be replayed without writing files by
omitting --export.
