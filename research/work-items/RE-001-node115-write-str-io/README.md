# RE-001 #3929 — Two io::Write formatting adapters

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference d99a5fc8e4. Static only. Foundation, rust-std. No gate request.

## Observation

The S3 residual ledger has two unattributed 62-byte FDEs. The earlier
RE-001-node115-residual-twin-classes grouping also names 0x4750ff0.
Only the following two receive credit. All addresses are hexadecimal
ELF VAs and ends are exclusive.

| write_str FDE | LSDA | table | +32 write_char | +40 write_fmt | common writer within row |
| --- | --- | --- | --- | --- | --- |
| 4750cd0..4750d0e | 34d1a4 | 64954f0 | 4750600 | 4750960 | 474c3a0 |
| 4750d10..4750d4e | 34d1b4 | 64955b0 | 474ff00 | 47509e0 | 4737a00 |

Each method has one RELATIVE reference at table +24. The 48-byte
descriptors have size 16, alignment 8 and a common drop at 0x4750a00.
Each +40 method references its own table and slot 0x64df6f0. Each +32
method expands a char before invoking the same three callees as +24.
The common second destination 0x4750a10 also receives the tail jump
from 0x4750a00. The last call goes to _Unwind_Resume at 0x63f0a50.

## Interpretation and comparison

A minimal File writer instantiates the sysroot default_write_fmt
adapter. Its object supplies one descriptor with four R_X86_64_64
entries. The compiler symbols identify the three fmt::Write methods
and the adapter drop. The four complete methods compare in both
families, including all 208 bytes of each write_char modulo its
three call fields. The compiler uses one local write_all section
for both the str and char paths. Comparing the two target call sites
per table independently identifies the corresponding writer. Swapping
the two str methods would preserve all unrelocated bytes and break
this agreement.

The two registered windows share source offset zero. Each agrees on
50/62 raw bytes and 50/50 stable bytes. The only masks are four-byte
R_X86_64_PLT32 fields at decimal offsets 11, 28 and 58 with addend
-4. census.json retains unlinked and raw bytes, field values, symbols,
target destinations, frames and supporting comparisons. Both exception
tables match. The compiler CFA program has four extra trailing zero
DW_CFA_nop bytes per str method. All other frame checks agree. The
landing pad at +50 stores the replacement error before resuming unwind.

For each byte, flipping one bit must either fail the stable comparison
or change the decoded destination. A one-byte short FDE fails the
range check. The build uses LLVM inline threshold 275. Threshold 310
in the same probe produced a 205-byte write_str, failing the extent
check. No code from either build is run.

## Replay from the checkout root

```bash
set -eu
p=research/work-items/RE-001-node115-write-str-io
d=$(mktemp -d work/write-str.XXXXXX)
for i in a b; do bash "$p/build.sh" "$d/$i"; done
python3 -B "$p/census.py" "$d/a" "$d/b" >"$d/replay.log"
diff -u "$p/offline.log" "$d/replay.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
python3 -B tools/byte_window_overlaps.py
```

Use Rust 1.95.0 on Linux x86-64. The first capture used --write on
census.py and --register on register.py. Registration uses the census
delta tool and moves its two rows to dep-rust-std.

## Limits

File is a representative. Its write_all is 417 bytes versus 303 and
362, and its Result drop is 177 versus 211. Those helpers have separate
registry comparisons. Their sizes and destinations do not determine
the two concrete writer types. No additional credit for siblings,
helper bodies, data, GOT contents, exception metadata or linked image.
