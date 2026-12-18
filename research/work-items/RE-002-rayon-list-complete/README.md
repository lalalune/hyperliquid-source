# RE-002 #11387 #3929 · Rayon list completions

Foundation / vendored-crates. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base d0cfbbbfb5. Can Rayon 1.10.0 reproduce all six remaining
ListVecFolder::complete candidates and their local cleanup targets?

## Evidence

The [old census](../RE-002-i3929-harness-same-extent-census/census.json)
selected equal lengths but missed 29 fixed bytes in total. [folders.py](folders.py)
replays those failures and reads the actual .eh_frame ranges. The table gives
unrebased ELF VAs, exclusive ends and one direct call per row. [records.json](records.json)
retains all 12 checked calls with caller FDEs, instructions, object names,
references, linked probe bridges, unwind bytes and comparisons.
[bodies.bin](bodies.bin) holds unplaced compiler output including controls.

| FDE | Call site | Stride | CGUs | Raw equal | Outside fields | Local cleanup |
|---|---|---:|---:|---:|---:|---|
| 0x229b890..0x229b985 | 0x29f8d08 | 20 | 4 | 218/245 | 217/217 | 0x2e4bd10 |
| 0x229b990..0x229ba8a | 0x29fa143 | 80 | 4 | 220/250 | 218/218 | 0x2de38c0, 0x2e4bdc0 |
| 0x35c3610..0x35c3706 | 0x3ebf640 | 104 | 4 | 216/246 | 214/214 | 0x4533d50, 0x4591e30 |
| 0x35c3a40..0x35c3b33 | 0x3ebe739 | 2064 | 4 | 216/243 | 215/215 | 0x4591af0 |
| 0x35c3b40..0x35c3c35 | 0x3ebfbe0 | 20 | 4 | 218/245 | 217/217 | 0x4592110 |
| 0x35c3e40..0x35c3f36 | 0x3ebf910 | 64 | 16 | 216/246 | 214/214 | 0x4532f20, 0x4591f30 |

All six test length at +16. Nonempty input transfers a vector into
a 40-byte node. Empty input with capacity releases the allocation by
stride. The two 20-byte cases scale capacity by four then five.
0x229b990 shifts by four then scales by five. The 104 and 2064 cases
use IMUL with 0x68 and 0x810. The 64 case shifts by six.

## Interpretation and controls

The independent [probe](probe) uses parallel filter_map and Vec collection
to retain the published Rayon implementation. Its lock derives from the
[earlier harness](../RE-002-i3929-tokio-rayon-crossbeam-wave2-census/harness)
with the Tokio workload removed. It pins Rayon 1.10.0, rayon-core 1.12.1,
crossbeam-deque 0.8.5 and tikv-jemallocator 0.6.0. Layouts are representatives.
The 104-byte stride and nested 72-byte allocation follow the
[funding analysis](../RE-010-i3919-exchange-rebuild-folder-complete).
The [checkpoint workers](../RE-009-i3910-checkpoint-rayon) independently
observed the 2064-byte case. The 80-byte model follows the
[snapshot row](../RE-001-node115-snapshot-row-drops) with a 24-byte
prefix and an 88-byte inner row. Its node cleanup reaches 0x2315b70.
That slice destructor compares against signed minimum plus two at
0x2315bd0 and has both a tree call at 0x2315c14 and a 32-byte allocation
stride at 0x2315c34. Nominal identities remain unknown.

* Four CGUs reproduce all six completions together. Each has a distinct
  linked address and a separate linked bridge that calls it. The 20-byte
  functions share unplaced bytes. Their assignment by sorted symbol is
  interchangeable. Their two 161-byte target list drops agree outside
  fields with the same probe address. The probe merges those drops.
  Neither helper earns credit. No single body is reused to supply a
  missing completion instance.
* At four CGUs the 64-byte row has 124/237-byte cleanup bodies instead
  of 129/253. Sixteen CGUs with Option<Vec<[u64; 2]>> recover both,
  including NEG/JO/JAE at 0x4532f61. Removing Option at sixteen CGUs
  leaves the caller unchanged but loses both cleanups. Sixteen CGUs
  produce 297 bytes at the 250-byte Entry case. Registration selects
  the build with both local matches for each row. There is no single
  demonstrated build with all nine cleanup matches.
* Across six selected STT_FUNCs, 1,304/1,475 bytes agree raw and
  1,295/1,295 outside 45 actual four-byte PLT32/GOTPCREL fields.
  CFI agrees after stripping trailing zero padding. All 192 object LSDA
  bytes agree from their target LSDA pointers. A shifted extent, first-bit
  corruption and missing first field each fail. The comparator also checks
  linked bridge and local call destinations. The target GOT slots
  0x64df480/490/4a0/4c0 resolve via RELATIVE to 0x6355830 (malloc),
  0x141e251 (allocation error), 0x635de30 (sdallocx) and 0x1680cab
  (panic in cleanup). Unwind_Resume uses PLT 0x63f0a50.

These comparisons constrain row layout and compilation context. They do
not distinguish every Rayon release or establish the original flags.
External helpers, recursive closure, CIE, exact LSDA boundaries, indirect
callers and final placement remain open. No sysroot registration or gate
change. Next test whether a separate compilation unit for the optional
row retains both of its cleanup shapes alongside the Entry case.

## Reproduce

Run from the repository root with fresh work/i28folder-a and -b, cached
locked crates and the tool versions in [offline.log](offline.log). Static
only. [build.sh](build.sh) compiles twice with ThinLTO, opt-level 3,
overflow checks, save-temps and five jobs. Each variant has two independent
target directories. The replay needs only the checked-in records and #115.

```sh
p=research/work-items/RE-002-rayon-list-complete
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/folders.py" --replay
bash "$p/build.sh"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -c 'import sys,capstone,elftools;print(sys.version.split()[0],capstone.__version__,elftools.__version__)'
python3 "$p/folders.py"
python3 "$p/register.py"
python3 -m unittest tests.test_audit_i3929_harness_same_extent_census_115
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Regenerate via folders.py --write, register.py --apply and make catalogue.
