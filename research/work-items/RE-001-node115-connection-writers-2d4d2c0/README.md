# RE-001 #3906 · Connection event records and owned strings

Static Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference a9c635cb0c. Four foundation inventory leads. The base
Writer call sequence and clocked record builds support ownership
of the wrappers only. No gate change or credit for callees.

## Observations

Each row gives an exclusive ELF extent, the FDE address, direct E8
sites, and the destination at the row serialization call.

| Writer | FDE | Calls | Row |
| --- | --- | --- | --- |
| 0x2d4d2c0..0x2d4d532 | 0x119d1cc | 0x2acdd23, 0x2ad1c3e | 0x25f4d70 |
| 0x2d4dc50..0x2d4de66 | 0x119d31c | 0x2ad08aa, 0x2ad48b7 | 0x25efdc0 |
| 0x2d4e080..0x2d4e297 | 0x119d3c4 | 0x2afab0b | 0x25f1b40 |
| 0x2d4e730..0x2d4e9b6 | 0x119d4c0 | 0x2ad0683, 0x2ad4690 | 0x25f4170 |

Calls in the two listener FDEs at 0x2accee0 and 0x2ad0db0 separate
three events. The rejection path loads the formatting fragment
at 0x4359f6 and passes a 40-byte value with an owned string at +0.
The age path loads "dropping connection" at 0x6056de and "max
connection age reached" at 0x6056f1. It also passes 40 bytes.
The terminal path reuses 0x6056de but passes 64 bytes. Its row
calls the timestamp encoder 0x2506050 twice, consistent with the
[disconnect observations](../RE-012-node115-gossip-stream-disconnect/).
The third caller 0x2afa140 loads the 42-byte label at 0x6061c2 for
a TCP stream over the concurrency limit. At 0x2afaac7 it writes
a word at record +16. The row tests a word against 1 at 0x25f1c8b.

[extra.rs](extra.rs) models rejection with owned text, an IP and an
unsigned count, and the terminal record with a label, IP, owned
reason, count and start time. The other two use borrowed labels
with an IP or a socket address. On rejection and disconnect only,
two additional allocator references release the string on normal
return or cleanup. Exact application types and formatter source
remain unknown. The socket type is a layout hypothesis. Its row
helper does not match.

## Rebuild and controls

| Start | Raw equal | Outside fields | Borrowed control size | LSDA and length |
| --- | --- | --- | --- | --- |
| 0x2d4d2c0 | 575/626 | 574/574 | 585 | 0x27bb78 +36 |
| 0x2d4dc50 | 491/534 | 490/490 | 516 | 0x27bbfc +24 |
| 0x2d4e080 | 492/535 | 491/491 | 516 | 0x27bc2c +24 |
| 0x2d4e730 | 595/646 | 594/594 | 585 | 0x27bc80 +36 |

[connection.py](connection.py) uses the [failure writers](../RE-001-node115-gossip-errors-2d4d750/)
for ELF reading and the common symbol and slot bindings. Two object
builds must agree including CIE, CFI and exception bytes. Only
four-byte GOTPCREL and PLT32 fields with addend -4 are masked,
then resolved for exact replay on a scratch copy. Each low-bit flip
and both one-byte shifts fail with those destinations fixed.
The 535-byte target has a second match before binding at 0x4e3eaa0.
There 0x4e507b0 and 0x50e6760 replace 0x2df6940 and 0x25f1b40.
That body fails the binding check and receives no credit.
The FLUSH slot resolves to 0x64ffe50. No direct vtable reference
appears in these four functions.

The four row helpers remain length misses in table order
(1170/1149, 1175/1157, 965/1571 and 1507/1496, source/target).
Liner drop, lazy file, buffer flush and error drop also miss.
[offline.log](offline.log) records versions, input hashes, raw bytes,
references and controls. [census.json](census.json) includes each
negative helper comparison. Original symbols are used before removing
local LLVM suffixes for reporting. Next resolve the two socket
formatting arms and compare row 0x25f1b40. Recursive dependencies,
dynamic data and final ELF identity remain open.

## Reproduce

From the repository root on Linux x86-64 with assertions enabled
and cached locked dependencies. Only compiled objects and static
target data are read. No node or visor execution is involved.

```sh
p=research/work-items/RE-001-node115-connection-writers-2d4d2c0
for i in 1 2; do
    bash "$p/build.sh" work/connection-$i
    bash "$p/check.sh" work/connection-$i >work/connection-$i.log
    cmp "$p/offline.log" work/connection-$i.log
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

To regenerate, run `python3 "$p/connection.py" work/connection-1 --write`,
repeat the checks, then run
`python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --register`
and `make catalogue`.
