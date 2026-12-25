# RE-007 #3916 Risk deficit scan through both cleanup functions

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 22ab735b520da926c0c975091183863ec088e6a2. Static ELF VAs.
Does one linked build preserve the scan's bridge, fold and two outgoing
destructor bindings? The parent recorded two separate object comparisons.

## Reproduce

From repository root on Linux amd64 with rustc 1.95.0 (59807616e), ThinLTO,
13 local CGUs, vendored dependencies and unchanged source and lockfile
pinned by the parent, Python 3.12, Capstone 5.0.7 and pyelftools 0.33.
Use empty build paths. No captured ELF or rebuilt ELF executes.

```bash
d=research/work-items/RE-007-node115-risk-deficit-scan/linked-fold
bash "$d/build.sh" work/mrscan1 work/mrscan2
python3 -B "$d/scan.py" work/mrscan{1,2}/release/recon | cmp - "$d/result.json"
CARGO_NET_OFFLINE=true python3 -B -m unittest -v tests/test_risk_deficit_scan_115.py
```

## Evidence and comparison

The two release ELFs are identical (digest in result.json). Each row retains
complete source and target hex, inferred Rust symbols, both FDE bounds and
the displacement map. Source destinations come from linked disp32 values
and dynamic relocations. Target placements use parent object records plus
the two drop bodies' shared deallocator slot. Only these disp32 fields
change by destination minus next PC. No bytes masked. A one-byte shift
of each binding fails and every individual placed byte flip fails.

| ELF start | raw code | placed | raw FDE | placed FDE |
|---|---:|---:|---:|---:|
| 0x3ebf2d0 | 679/714 | 714 | 73/80 | 80 |
| 0x3914420 | 566/595 | 595 | 88 vs 84 | unmatched |
| 0x36d2c20 | 124/132 | 132 | 69/76 | 76 |
| 0x38eeba0 | 124/132 | 132 | 70/76 | 76 |

The bridge call at 0x3ebf349 reaches the compared fold. Its two cleanup
calls at 0x391464e and 0x3914666 select distinct copies. Both load and
tail-dispatch through 0x64df4a0 (relative addend 0x635de30). The fold's
32 bytes through the LSDA type base agree raw. Its FDE has four additional
trailing zero bytes in Rust. Only the payload excluding length and excess
NOPs agrees after placing CIE, start and LSDA references. The split guard
retains mid > len and line 843 column 40, with unequal path lengths
91 and 60 (redacted hashes retained).

## Limits

Four existing dependency bodies, zero raw equal, four placed equal.
This tests consistency under declared placement. The scan::deficits
stand-in is a six-byte trampoline here. Its downstream margin body is
1383 vs 880 bytes, folder complete is 238 vs 250. Neither is credited.
Other helpers, full personality and type table semantics, diagnostic paths,
production account layout and final image remain open. Five tests passed
(tests.log, final line is exit status) on retry after a 60-second shell
timeout. Shared catalogue-check reported stale research/catalogue/byte-coverage.json
before this packet. No registry or gate request. Next check the parallel
extension caller in this same ELF.
