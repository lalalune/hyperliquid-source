# RE-001 / RE-002 • Lock ordering diagnostics and their field tables

Foundation utilities #3906. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses before load bias. Source baseline
`c998c7c7343c0a37aa6a33677e76d62124c4b1e5`.

The [writer](../RE-001-node115-lock-order/README.md) returns 224 bytes
on a reverse edge. Does the independently rebuilt diagnostic use those
fields in the order the writer returns them? Can the compiler references
be placed from separate data evidence without reading the displacements
in the functions under test?

## Layout and callers

The first violation formatter at `0x15441c0` loads the record pointer
at `0x15441ce` and derives offsets 64, 112 and 168 in the next three
instructions. The four vtables starting at `0x63fdf88` select a 64-byte
pair, a 48-byte witness, a 56-byte site and an 8-byte reference to the
second site. The latter uses a pointer built on the stack at `0x15441e0`.
This accounts for 64 + 48 + 56 + 56 bytes in the record. Each pair formatter
has four references to the same [key formatter](../RE-001-node115-lock-name/README.md)
at `0x1551df0`, covering both keys in both compact and indented output.

| Violation | First field table | Pair | Witness | Site | Site reference |
| --- | --- | --- | --- | --- | --- |
| `0x15441c0` | `0x63fdf88` | `0x15509f0` | `0x15527d0` | `0x1552350` | `0x15440e0` |
| `0x29af630` | `0x6444d98` | `0x29f7c10` | `0x2a01640` | `0x2a010a0` | `0x29af520` |
| `0x4773220` | `0x6496b98` | `0x47753a0` | `0x47757b0` | `0x47755f0` | `0x4773140` |
| `0x4f0dc00` | `0x649fdb8` | `0x4fb03d0` | `0x4fb4750` | `0x4fb3800` | `0x4f0de70` |

## Placement and controls

[identity.rs](identity.rs) reuses the name harness and its MIT key
implementation. [violation.rs](violation.rs) instantiates the integrated
Rust diagnostic with that key. The Cargo sources and licenses are the
[locked name comparison dependencies](../RE-001-node115-lock-name/Cargo.toml)
and Rust 1.95.0 sysroot. No captured code executes.

1. Identify the four groups by ascending address within each formatter
   role in the [prior census](../RE-001-node115-first-party-wave4-consolidation/census.json).
   The four copies of each label run in `.rodata` and the four 32-byte
   key payload tables in `.data.rel.ro` are assigned in the same order.
   Unique adjacent strings locate punctuation and the four-space indent.
2. Find the contiguous witness, site and site-reference tables by header
   and relative relocation to the known methods. Their predecessor supplies
   the pair method. Resolve the two location tables by method and size.
   Walk the compiler's vtables, following section or symbol relocations.
   Check each table byte, including empty drop slots, and its method
   relocations. The padding writer at `0x64078f8` has three methods,
   `0x1686bd0`, `0x1686b70` and `0x168aa10`. The third points back to that
   table and jumps through the unique GOT slot for `core::fmt::write`.
3. Resolve 155 PC32 and 35 GOTPCREL fields from those bindings. Each
   compiler field starts at zero and has addend -4. Write S + A - P using
   the data location or the unique GOT slot as S. Compare the whole result
   directly with the native FDE. The final comparison has no masks.
4. Misbind the first field of each violation to a different valid field
   table. For each other function shift its first binding by one byte.
   All 23 controls pass the old relocation masks and fail full comparison.
   [The report](comparison.json) retains their mismatch offsets, original
   differences, table contents and the unwind programs.

The [original objects](unlinked.bin) agree on 5,082 of 5,841 bytes.
The [linked code](linked.bin) agrees on all 5,841. Sixteen existing
first-party methods cover 3,312 bytes. Two padding methods were also
in the registry. The four pairs and padding write_fmt add five dependency
FDEs totaling 1,804 bytes. Prior candidates remain available. Eight further
CodeLocation methods match after relocation masks only and are excluded
from the linked count. Their literal and table placement, transitive
formatter internals, the observer body and full code/data identity remain
open. No milestone gate changes.

## Replay

Use Linux x86-64, Rust 1.95.0 and the offline Cargo cache. The probes
use optimization level 3, PIC, ThinLTO, 16 codegen units and overflow
checks off. The first group uses a ThinLTO instruction import limit
of 2,500. It yields a 462-byte pair body with two direct references
through the PadAdapter write_str slot. The default limit yields 441 bytes
and two calls through the trait object in the other groups. Both builds
are retained in the archives. This establishes a reproducible compiler
configuration for these functions. The original build flags remain unknown.

```sh
p=research/work-items/RE-001-node115-violation-link
python3 -B "$p/rebuild.py" work/registry-id/rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

See [offline output](replay.txt). The replay verifies the digest, real
FDE extents, CIEs and CFI before accepting the report and both archives.
