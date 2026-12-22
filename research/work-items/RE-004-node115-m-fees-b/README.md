# RE-004 #3913 · Fee scaler panic data on Linux x86-64 #115

Can the owning scaler reproduce both open Location objects from the fees census even though the code extents differ?

Base bf0aa906413e5f939677e90712503e713629347f. Static input artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT, non-UI. The local RE-004-i3913-daily-ledger-settlement packet identifies
lalalune/hyperliquid-source issue 3913. Valid for this bounded question based on main.
No hosting lookup or live status check.

## Evidence

RE-002-node115-data-objects/objects.tsv.xz records zero equal bytes for both
fees rows below. RE-004-node115-fees-data-objects/census explicitly leaves them open.
RE-001-i3913-fees-relocations-wave2/inputs.json already records PC-relative targets.
The increment is the complete object comparison from an independent ET_REL through
a linked PIE and both resolved path slices, without requiring equal caller sizes.

The MIT project source src/node115-fees/src/owned_scaling.rs supplies the types
and conversion. The probe replaces its closure with a local function, omits tests
and retains the scaler via black_box. Source path and unwrap coordinates are
deliberately modeled from prior observations. This tests whether rustc emits the
whole shared record with these inputs. It cannot independently infer original source
spelling or line layout. No manually encoded Location or target bytes enter the build.

The three PC32 relocations name one section with one R_X86_64_64 path relocation.
In each linked ELF three RIP-relative LEAs preceding indirect calls converge on
one record. Each GOT entry resolves via R_X86_64_RELATIVE to a helper loading
the same 43-byte Option failure message. The target FDE spans 0x46a6860..0x46a69cf.
The linked probe spans 374 bytes versus 367. The common failure message supports
the unwrap interpretation. Helper equivalence, cleanup and caller equivalence remain open.

| Data candidate VA | Length | Comparison |
| --- | ---: | --- |
| 0x6493610 | 24 | zero storage at +0..8 and resolved RELATIVE referent, exact length, line 45, column 42 |
| 0x444209 | 22 | entire path slice, excludes padding |

Only pointer addresses are normalized by following relocation addends.
The adjacent slice at 0x6493628, its pointer substituted alone and a one-byte
path shift all fail. One low-bit flip per nonpointer byte fails independently.
These are data candidates only. No registerable code window, registry or gate change.
The census Vec Debug tables 0x6452bc8 and 0x64690b0 remain outside this comparison.

## Replay from root

Python 3.12.3, pyelftools 0.32, Capstone 5.0.7, rustc 1.95.0 (59807616e).
The script runs `rustc +1.95.0 -O -Coverflow-checks=yes --emit=obj,link --out-dir <temporary-directory> l1/src/fees/compute.rs`
from this directory. Neither ELF is executed. Use the existing work/index/node-115-fde.tsv.

```sh
set -eo pipefail
p=research/work-items/RE-004-node115-m-fees-b
python3 -B "$p/replay.py" | diff -u "$p/offline.log" -
sha256sum -c "$p/MANIFEST.sha256"
```

make doctor completed. make verify authenticated the binary and imports then
stopped at the preexisting tools/elf_index.py packet digest mismatch.
