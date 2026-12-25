# RE-009 #3910 · Rebuild the family map collector called from owned DB open

Storage, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 80233594078b5fbfd91e3ccbe7425aaa22af7043. Static Rust comparison.

## Reproduce

From project root with work/index, Python 3.12.3, binutils 2.42,
pyelftools 0.33, Capstone 5.0.7 and rustc 1.95.0 on x86-64 Linux.

~~~sh
set -eo pipefail
d=research/work-items/RE-009-node115-owned-db-open-budget
python3 "$d/pair-reserve/replay.py" | diff - "$d/pair-reserve/offline.log"
python3 "$d/pair-collector/replay.py" | diff - "$d/pair-collector/offline.log"
~~~

## Evidence

Change types: non-ui

Proof of change: pair-reserve's single staticlib had 415 bytes for the
416-byte map collector. Split family-fold/pairs.rs and the Handle from
iterator-release/release.rs into a bitcode rlib and the allocator into a
ThinLTO staticlib with explicit resize dispatch. Both use 64 codegen units,
-O and overflow checks. See build() for the exact rustc commands. This
is an independent compilation experiment with unlinked native declarations.
No change to the production fragment or Cargo dependencies.

Runtime logs: offline.log records the ELF VA call at 0x3d5faad into
0x5c409d0, complete FDE disassembly, raw object bytes and relocations.
Text file offsets subtract 0x1000. The collector calls the exact vector
instance at 0x5c40a1a. Zero skips leaf allocation, one skips sorting,
2 through 20 use the compared insertion sort with two memcmp imports,
and 21 or more select 0x5c41320 through slot 0x64ec448. The nonempty
path requests 368 bytes then calls bulk_push at 0x5c40ac9. The unwind
edge at 0x5c40b63 binds a different local copy of vector cleanup from
the inner collector. Each was located by its referencing relocation.

## Implementation and comparison

Test results: Two builds reproduced offline.log byte for byte. Raw counts
by VA are 390/416 at 0x5c409d0, 127/136 at 0x5c40b70, 294/300 at
0x5c3fc00, 302/340 at 0x5c416e0 and 127/136 at 0x5c41650. In total,
1240/1328 raw and 1328/1328 placed bytes match across five FDEs.
Each signed displacement uses observed destination or slot minus field
VA minus four, without masks. All 38 changed code samples rejected.
Object exception tables equal 28 and 52 file bytes starting at 0x3fdb00
and 0x3fdb6c respectively. All 80 single-byte changes rejected.

## Results and limitations

Existing dependency and drop windows overlap these results. No new
registration or gate requested. Placement assumes target layout.
The allocator dispatch is a hypothesis. finish_grow remains 266 versus
233 bytes, with both hashes retained. Native implementations, PLT,
the full caller, broader unwind metadata and ELF identity remain open.
Next compare the bulk_push symbol from this same compilation including
its panic data and iterator disposal edges.
