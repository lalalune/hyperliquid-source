# RE-001 #11362 · Signed authorization list dispatch

Foundation / vendored-crates with EVM callers. Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ad73ec171610d43450fcbaed2780234c0e43a741. Scope is this directory.

## Evidence

The catalogue flags both collect_seq twins as destination unverified.
RE-011-i3918-evm-authorization-2337060 already observed eight element
calls. Here the complete caller bodies bind those edges together with
the headers, finalizers, allocation, overflow and cleanup paths.

| Adapter | ELF VA range from .eh_frame | Array header | Finalizer | Element destinations in address order |
|---|---|---|---|---|
| 0x233bc40 | 0x2258060..0x22583ac | 0x25e7940 | 0x227e2e0 | Write, Write, Write, Vec |
| 0x2339e80 | 0x2262880..0x2262bcc | 0x25e7c10 | 0x227e1b0 | Vec four times |

Both adapters reference authorizationList at 0x5eab95. The Vec adapter
copies 16 bytes then writes the final t. The list length at +16 is
shifted by seven for the byte extent. Nonzero upper 32 bits route to
buffer setup at entry +0x16a. The stack serializer at rsp+16 reaches
Vec 0x23372c0 even from the Write collector. A successful buffered
element with count 0xffffffff branches to the addition overflow panic
through 0x64df520 with encode.rs line 525 column 17. The alternate
Write call at 0x225825d loads the outer serializer from rsp+56 for
0x2337060. These are static branches. No large allocation was run.

## Reproduce

Repository root, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33.

    d=research/work-items/RE-001-node115-function-owners/authorization-collect-seq
    python3 -B "$d/replay.py" >work/collect11362 && cmp work/collect11362 "$d/offline.log"

## Comparison and limits

Archived rustc 1.95.0 ThinLTO rmp-serde 1.3.0 extracts from
RE-005-node115-wave20-rmp-serde-c-census records 11 and 56 (MIT).
Each matches 798/844 bytes raw and 844/844 after S-4-P for seven
PLT32, five GOTPCREL and one PC32 field. No masks. Zero raw-exact,
two placed, zero unmatched. Five RELATIVE addends and the unwind
jump slot checked separately. All 1,688 single-bit mutations and
26 incorrect bindings rejected, including eight element substitutions.
offline.log retains the raw bytes, source offsets, hashes and edges.

Controller can refine both twin labels to authorizationList collect_seq
and strengthen the EVM leads for the two element bodies. Bindings are
target-specific, without an original linked symbol graph. No new build,
unique generic type, exhaustive indirect callers, additive coverage or
gate claimed. Next resolve which identical finalizer instances are
reachable from the two serializer families.
