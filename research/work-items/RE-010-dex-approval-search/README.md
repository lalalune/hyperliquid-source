# RE-010 #3920 · Bind the two DEX approval searches in one guard build

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 84def82733 plus the [guard probe](../RE-010-dex-approval-guard/README.md)
in this branch. Its one-CGU tree helper missed by one byte. Can the guard and
both complete helper bodies agree in one compilation, with exact symbol edges?

## Reproduce

From repository root on Linux x86-64 with pyelftools 0.33 run

```sh
mkdir -p work
python3 -B research/work-items/RE-010-dex-approval-search/replay.py
(cd research/work-items/RE-010-dex-approval-search && sha256sum -c MANIFEST.sha256)
```

The verifier builds the sibling Rust source twice in fresh directories.
It substitutes the body of the one-line find wrapper at its only use to
call VecDeque directly. The resulting source hash and compiler options are
in [comparison.json](comparison.json). Both builds use rustc +1.95.0 and
three codegen units, retaining the guard probe's inline threshold of 70.
Only the comparison script runs. No node execution.

## Evidence

All coordinates are ELF VAs. The complete guard at 0x4527670..0x4527821
retains the exact unlinked bytes of the one-CGU candidate (394/433 raw,
393/393 outside ten RELAs). Its PLT32 fields +0xbf and +0xe9 name the
actual search_tree and binary_search_by STT_FUNC definitions across CGUs.
Their linked destinations are 0x35bea90..0x35beb83 (239/243 raw) and
0x455ada0..0x455afe1 (557/577 raw). All three .eh_frame extents qualify
with only four-byte ELF RELA fields excluded. No duplicate registration.

For the helpers, the sole import is memcmp. The guard verifier checks
GLOB_DAT and the symbol at GOT 0x64dfb50 independently. Computing GOT
slot + addend - field VA for all six GOTPCREL operands gives 820/820
bytes raw equal after placement. A wrong displacement still passes the
mask but fails placed equality for each helper. An opcode flip fails
the unplaced comparison. [Output](offline.log) records this replay.

This resolves the earlier tree size mismatch for this alternative build.
No inference about the original CGU count, original generic types or
libc implementation. No component gate change. The remaining guard
edges include the full error destructor and Debug implementation.

## Linked code and unwind data

The alternative [RE-007 probe](../RE-007-i3920-dex-registry-approval/)
on main at 166a594cb0 emitted 610 bytes because traversal was inlined.
This three-CGU build retains both direct calls. With the ten symbol
assignments in the guard packet and six memcmp references, applying
S + A - P to the zero fields in the objects yields 1,253/1,253 bytes
equal across the three complete text bodies. These are conditional on
the specified external placements. In particular the Location and error
vtable are assigned addresses, without reproducing their full contents.

Run the additional check twice internally and compare the retained log
from repository root with the same toolchain and flags as above.

```sh
p=research/work-items/RE-010-dex-approval-search
python3 -B "$p/unwind.py" > work/dex-unwind.log
cmp "$p/unwind.log" work/dex-unwind.log
```

The verifier follows each object PC32 link to its function and the
back-pointer to the corresponding CIE. It recalculates the CIE distance,
PC and LSDA links for the target addresses. [Raw output](unwind.log)
preserves the full records before and after placement and the target.

| Function VA | FDE VA | Object / target bytes | Placed result |
|---|---|---|---|
| 0x4527670 | 0x12aa67c | 88 / 84 | four extra terminal DW_CFA_nop |
| 0x35bea90 | 0xdddbe4 | 80 / 76 | four extra terminal DW_CFA_nop |
| 0x455ada0 | 0xed0e24 | 76 / 76 | equal |

The two longer records end their respective object sections. The only
allowed differences are the four zero instructions there and the
corresponding length increase. Every one-bit test (one per object byte,
244 total) fails the comparison. Neither longer record earns raw credit.
The shared 24-byte CIE at 0xca6ed8 is identical. The guard's 32-byte
CIE at 0x103d604 matches after placing its indirect PC32 personality
reference at 0x64efa28. The ELF RELATIVE there names 0x5cad7b0.
The object independently names rust_eh_personality through DW.ref.
The guard's complete 36-byte exception section including padding is
equal at 0x33e458. Neither search has an LSDA. Personality implementation,
linker padding policy and runtime unwinding remain unverified.

## Reproducing the linked diagnostic data

A second variant reuses the MIT lookup in RE-007-i3920-dex-registry-approval,
substituting the probe error import and matching its NoDex variant name.
The inlined get now supplies the panic Location. With UnknownPdi spelled
out at that site the exploratory candidate gave column 35. With the
existing lookup the compiler emits line 11 column 29. The path and
coordinates are deliberate input constraints. The useful test is whether
this projection preserves the text and three unwind comparisons together.

```sh
p=research/work-items/RE-010-dex-approval-search
python3 -B "$p/metadata.py" > work/dex-meta.log
cmp "$p/metadata.log" work/dex-meta.log
```

[Two-build output](metadata.log) confirms identical object text hashes
and unwind comparisons. The diagnostic at 0x7d3212 (43 bytes), Location
at 0x648b990 (24), NUL-terminated path at 0x434c18 (38) and vtable at
0x648c5f8 (32) agree byte for byte before dynamic relocation. The three
zero pointer fields are checked separately against object R_X86_64_64
edges and target RELATIVE addends. Both guard drop sites reference the
same object function as the first vtable entry. The Debug and drop bodies
remain external assignments. No original source spelling is inferred.
