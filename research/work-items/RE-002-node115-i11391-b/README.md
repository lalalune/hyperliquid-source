# RE-002 #11391 · Does unrestricted LLD code folding preserve #115 dispatch copies?

Foundation / whole-node build provenance, profile.rustflags and interpretation of
duplicate counts. Base bf0aa906413e5f939677e90712503e713629347f.
Linux x86-64 node #115 only, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
New MIT source in this packet. Static offline analysis only.

## Issue assessment and contribution

The supplied lalalune #11391 is valid but partly stale on this revision.
docs/TOOLCHAINS.md already cites the LTO and profile pairs, CPU census and link
tests. RE-002-node115-build-plan/build-plan.json still leaves profile.codegen_units,
profile.rustflags and dependency inputs unresolved. The unit count argument
depends in part on whether the linker collapses equal copies.

[Prior Vec dispatch evidence](../RE-002-node115-hashbrown-bufmut-raw/README.md)
established all 28 windows. [Unit order analysis](../RE-005-node115-serialize-entry-unit-order/README.md)
argued for absence of aggressive folding from other duplicate bodies.
The new evidence is a controlled link of the same 14 independently compiled
objects with four ICF settings, comparing the number of distinct **destinations**
for two complete byte-identical families, including a safe-mode control.
No new windows, registry rows, coverage or acceptance credit.

## Replay

From the repository root with work/index/node-115-fde.tsv present, Python 3.12.3,
pyelftools 0.32, rustc +1.95.0 (59807616e) and its bundled LLD 22.1.2:

```sh
set -e
d=research/work-items/RE-002-node115-i11391-b
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 "$d/replay.py" > work/i11391-b-replay.log
diff -u "$d/offline.log" work/i11391-b-replay.log
```

[Replay](replay.py) specifies every subprocess argument. For i = 0 through 13
it builds [probe.rs](probe.rs) with ROOT=view$i, --crate-name unit$i,
--crate-type lib --emit=obj -Copt-level=3 -Coverflow-checks=yes
-Cforce-unwind-tables=yes. The sole link variable is omission or inclusion
of --icf=none, --icf=safe or --icf=all. rust-lld -flavor gnu -pie
--gc-sections --eh-frame-hdr --entry=view0 and --undefined=view1 through
--undefined=view13 retain the table-producing roots in numeric object order.
These are static inspection fixtures with no process startup implementation.
No executable is run. Preflight make doctor passed and make verify passed
imports then failed at the existing tools/elf_index.py packet hash mismatch.

## Measurements

[Raw log](offline.log) gives ELF virtual addresses. Column one is the
RELATIVE relocation slot at table +24. Columns two and three are the
destinations at +24 and +40. For example 0x63f4508 and 0x63f4518 point
to 0x1427790..0x142779f and 0x1427290..0x14272a2 respectively, ends exclusive.
Each table has receiver size 24 and alignment 8. The unsigned remaining
capacity and nonzero test compile to 15 and 18 bytes. All objects agree,
with no method text relocations. The replay checks the node digest, filters
indexed extents, checks .eh_frame_hdr entries and decodes the corresponding
zR FDE starts and ranges directly. It compares entire bodies without masks
and checks paired R_X86_64_RELATIVE addends in .data.rel.ro.

| Image | Paired tables | Distinct remaining | Distinct available |
| --- | ---: | ---: | ---: |
| #115 | 14 | 14 | 14 |
| default, none, safe (same file digest) | 14 each | 14 | 14 |
| all | 14 | 1 | 1 |

The all link keeps every table but redirects each pair to 0x1850 and
0x1860. A one-bit change to the comparison object's XOR opcode and a
separate in-memory redirection of the first +40 reference to the second
table's destination each fail the complete dispatch coverage check.

## Inference and limits

Exclude unrestricted --icf=all for these separately emitted, eligible
sections under this link model. Counting tables alone would miss the
difference. Safe and disabled folding remain indistinguishable here.
The stripped node lacks original section boundaries and link directives.
Larger combined sections or per-symbol exclusions could preserve duplicates
even with aggressive folding. The independent trait uses ManuallyDrop to
isolate two methods and omits the original destructor and other methods.
Only those two bodies and their slot relationships are compared. Fourteen
input crates model multiplicity, without identifying a crate count, CGU
count, ThinLTO partition or exact original flags. A further discriminator
would need matched direct-call-only duplicates with known address-significance
metadata that safe mode actually folds. No whole-image equivalence claimed.
