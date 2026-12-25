# RE-005 #3917 bridge invalidation cleanup personality

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base 0da84263ec7af3e5d3da35a4b05d54b848dd702b. Static analysis only.

## Reproduce

From the repository root with Python assertions enabled

~~~sh
d=research/work-items/RE-005-node115-bridge-request-abi-layout/invalidation-personality-link
bash "$d/run.sh" >work/bridge-link.log
cmp "$d/offline.log" work/bridge-link.log
~~~

The log uses the two retained independent ThinLTO builds from sibling
invalidation-unwind-tables. The command rebuilds the same MIT RE-009
harness twice with its lockfile, default linker and logged toolchain.
No captured program or generated library runs.

## Evidence

Change types: non-ui
Test results: Two matching object sets. One shared CIE, 28/32 raw bytes and 32/32 placed. Wrong slot, encoding, displacement and handler opcode rejected.
Proof of change: The prior unwind packet assumed the common CIE. Now both codegen units independently predict its indirect personality field and the relocation at the referenced cell.
Runtime logs: [Inputs, version details, FDE edges, bytes and comparisons](offline.log).

All addresses are ELF VAs. The caller 0x3da7c40, fold 0x3d3a240,
vector drop 0x3d93f40 and recursive token drop 0x3d8fae0 share
0x103d604 via backward FDE references. Follow the last three from
their object text relocations to their object CIEs. Encoding 0x9b
at +18 selects indirect signed PC-relative data. The PC32 relocation
at +19 names DW.ref.rust_eh_personality with zero addend. Its ABS64
reference becomes a single RELATIVE write to .data at 0x64efa28
with addend 0x5cad7b0. Locate that unique slot by entry identity
from RE-012-unwind-personality-inputs-115 before computing slot minus
field VA. All CIE bytes compare without masks.

## Limits

The handler symbol attribution is supported by a second comparison
against the same build's rust_eh_personality. All 1387 bytes outside
13 four-byte PC32/GOTPCREL fields match across its 1439-byte FDE.
The log lists each field and raw difference. Those destinations remain
open. No runtime exception claim or inferred global layout. The 285-byte
caller remains excluded from object identity. Shared unwind data only,
no bridge text registration or gate change. Next compare the caller's
own FDE and action table against the 283-byte batch-8 reconstruction.
