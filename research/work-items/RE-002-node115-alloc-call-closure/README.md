# RE-002: direct-call closure of the registered rust-alloc windows (partial)

- Component: rust-alloc dependency code. Issue: #11390 (part of #3929). Lead task: call-target closure.
- Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301, read as
  data and never executed.
- Claim status: inventory only. No window is registered, moved or retagged; no gate changes.
- Inputs: the registry at ee5c059493 and RE-001 `owners.tsv.gz`, pinned in [projection.tsv](projection.tsv);
  `.eh_frame` through `tools/fde_extents.py`; Capstone 5.0.7.

## Question

Which direct `call rel32` and `jmp rel32` destinations of the registered rust-alloc windows are themselves registered,
and who owns the ones that are not?

## Method ([closure.py](closure.py))

1. Take every node115 window whose `dependency` is `rust-alloc` (9,644 windows, 6,287,880 bytes, no two with the same
   extent). Decode each with Capstone and keep the 5-byte `call/jmp` with opcode `E8/E9` whose destination lies outside
   the window.
2. Classify each destination: start of a registered window (with its owner), inside a registered window, a PLT stub,
   an unregistered FDE start (owner, class and rule from `owners.tsv.gz`), or none of these.
3. Pin the registry and owner rows the result depends on in `projection.tsv`, so the check does not drift when other
   windows are registered. `--refresh` rebuilds it from the live registry.

Cross-check (in [offline.log](offline.log)): `objdump -d` over the whole binary, grepped for direct calls and jumps to
`0x23001a0`, `0x2309b80` and `0x29f5860` and restricted to sites inside the pinned alloc windows, gives 8 callers / 18
sites, 8 / 18 and 4 / 8, the same as [callees.tsv](callees.tsv).

## Observations ([summary.json](summary.json))

| Destination kind | Targets | Bytes |
| --- | ---: | ---: |
| start of a registered window | 6,955 | |
| PLT stub | 1 | |
| unregistered FDE start | 622 | 580,017 |
| inside a window, or no FDE start | 0 | |

Every direct destination is a function start. Registered destinations by owner: rust-alloc 3,780, rust-core 2,877,
vendored-crates 145, rust-std 11, first-party components 142.

Unregistered destinations by the RE-001 owner table:

| Owner (owners.tsv) | Functions | Bytes |
| --- | ---: | ---: |
| sysroot:alloc | 326 | 407,698 |
| unknown | 178 | 100,572 |
| sysroot:core | 98 | 42,408 |
| first-party components (abci 3, dex-registry 3, exchange 1, foundation 2, l1-shared 1, node-runtime 1, orderbook 1, risk 3, storage 1) | 16 | 27,112 |
| sysroot:std | 3 | 1,826 |
| crate:hashbrown | 1 | 401 |

## Inferences

- The direct-call closure of the registered alloc code is 91.8% registered by target count (6,956 of 7,578 including the
  PLT stub). The 326 sysroot:alloc and 98 sysroot:core destinations are the alloc and core work that the current alloc
  windows depend on directly; [callees.tsv](callees.tsv) ranks them by caller count for the part workers.
- First-party destinations are expected: library generics call out-of-line closures and element drops of the crate types
  they are instantiated for. They are not alloc work.

## Data references ([data.py](data.py), [data-summary.json](data-summary.json), [data-refs.tsv](data-refs.tsv))

Question: which data objects do the registered rust-alloc windows reference RIP-relatively, and how many of their bytes
does the [data-object partition](../RE-002-node115-data-objects/README.md) already mark equal to a build?

Method: decode the same pinned alloc extents with Capstone detail and keep every RIP-relative memory operand whose
address lies in `.rodata`, `.data.rel.ro` or `.data`. Map each address to the partition object that holds it. The object
rows used are pinned in [data-projection.tsv](data-projection.tsv) with the digest of the `objects.tsv.xz` they came from.

Observations: 727 distinct addresses, each inside one object (none outside the partition). 727 objects, 21,522 bytes,
8,677 of them equal to a build. Objects whose only owner is rust-alloc: 408 objects, 11,583 bytes, 3,872 equal.

| Kind (rust-alloc only) | Objects | Bytes | Equal |
| --- | ---: | ---: | ---: |
| panic location | 220 | 5,280 | 1,536 |
| text, referenced | 113 | 4,440 | 1,365 |
| jump table | 48 | 864 | 292 |
| Rust vtable | 22 | 784 | 480 |
| binary data, referenced | 4 | 199 | 199 |
| constant loaded by code | 1 | 16 | 0 |

Shared objects (also used by other owners): 319 objects, 9,939 bytes, 4,805 equal; see `data-summary.json`.

Cross-check: `objdump -d` finds 34 sites that reference `0x6465188`, each in a different pinned alloc window; `data-refs.tsv`
records 34 alloc users. That Location (`library/alloc/src/collections/btree/node.rs` 1537:13, decoded by `data.py`) and
`0x64651b8` (node.rs 1585:22) are each used by 34 registered alloc windows, yet the partition marks neither as equal.

Inference: the equal count of the partition depends on which harnesses it compared (its `harnesses.txt`), and many alloc
windows were registered after it ran. Rerunning that comparison with the current alloc harnesses is the likely way to
raise the equal bytes; this packet does not do it.

Unknowns: data reached only through other data (vtable slots, pointer tables) and objects referenced only by
unregistered alloc functions are not counted here.

## Indirect calls through the GOT ([got.py](got.py), [got-summary.json](got-summary.json), [got-targets.tsv](got-targets.tsv))

Method: keep every `call/jmp [rip+X]` of the pinned alloc extents whose slot lies in `.got` and resolve the slot through
`.rela.dyn`. RELATIVE slots hold an address in the binary and are classified like the direct targets (rows pinned in
[got-projection.tsv](got-projection.tsv)). GLOB_DAT slots are imports.

Observations: 37,552 sites use RELATIVE slots and 12,729 use GLOB_DAT slots (imports). 8,327 register-indirect and 251
other memory-indirect calls are counted but not followed. The RELATIVE slots hold 812 distinct functions: 802 are
registered window starts (rust-core 438, rust-alloc 326, vendored-crates 14, native-libraries 10, rust-std 9, first-party 5),
and 10 are unregistered FDE starts (9,406 bytes: unknown 6, chrono 1, std 1, alloc 1, action-wire 1).

## Unwind records ([unwind.py](unwind.py), [unwind-summary.json](unwind-summary.json), [unwind-open.tsv](unwind-open.tsv))

Method: join the rust-alloc windows of the live registry (pinned in [unwind-projection.tsv](unwind-projection.tsv), one row
per start) with the bulk unwind comparison
[RE-002-node115-unwind-comparison](../RE-002-node115-unwind-comparison/README.md): its results.tsv gives equal, padding
or call-site-ranges per rebuilt start, its open.tsv names registered windows it did not rebuild and why. Windows in
neither are checked against the FDE table of the node. No build is run here.

Observations: 10,372 alloc windows (6,662,708 B).

| Status | Windows and bytes |
| --- | --- |
| unwind record equal | 8,510 windows, 5,256,981 B |
| equal except end-of-object padding | 30 windows, 30,593 B |
| call-site ranges differ (0x1542210) | 1 windows, 275 B |
| survey did not build the packet (open:not-built) | 913 windows, 895,768 B |
| survey build failed (open:build-failed) | 130 windows, 76,585 B |
| survey bound another build (open:other-build) | 57 windows, 41,128 B |
| registered after the survey, one complete FDE | 731 windows, 361,378 B |

unwind-open.tsv lists every window that is not equal, with the survey packet that holds it. The largest not-built
groups are RE-002-node115-btree-owned-values (23 windows, 76,435 B), the two hashbrown residual split links
(32 windows, 123,605 B) and RE-002-node115-alloc-ring-row-units (73 windows, 57,535 B).

Inference: no alloc window has a known unwind difference other than the one call-site-range case the survey already
explains (codegen-unit split). The remaining 1,831 windows are not compared, not shown different. Closing them is a
rerun of the survey tool over those packets, not new reverse engineering.

## Data that names alloc code ([vtables.py](vtables.py), [vtable-summary.json](vtable-summary.json), [vtable-refs.tsv](vtable-refs.tsv))

Method: every `R_X86_64_RELATIVE` relocation outside `.got` whose addend is the start of one of the 10,372 alloc windows
in unwind-projection.tsv is a slot in data that names alloc code. Each slot is placed in its object from
RE-002-node115-data-objects (objects.tsv.xz; rows and digest pinned in [vtable-projection.tsv](vtable-projection.tsv)).

Observations: 213 slots, all in `.data.rel.ro`, name 176 alloc functions; 0 slots lie outside a known object. The
slots sit in 166 Rust vtables (7,744 B, 2,328 B equal per the data-object partition) and 4 function pointer tables
(192 B, 0 equal). 122 of the 170 objects have no equal byte yet. vtable-refs.tsv lists every object with its
owners column from the partition, the number of alloc slots and the alloc functions named.

Inference: the vtable bytes are compared by RE-002-node115-data-objects, whose harness list predates most alloc windows
(see the data reference section). A rerun with the alloc harnesses is expected to raise the equal bytes; not done here.
Owners such as `(uncompared function)` mean another slot of the same vtable is still open.

## Unknowns

- Register-indirect calls (vtables, closures through `call reg`) are not followed.
- The 178 unknown destinations have no owner in the RE-001 table. Their owner is not established here.
- Owner labels of unregistered destinations come from `owners.tsv.gz` as pinned; they are leads, not proof.

## Reproduce

```
python3 research/work-items/RE-002-node115-alloc-call-closure/closure.py
python3 research/work-items/RE-002-node115-alloc-call-closure/closure.py --refresh
python3 research/work-items/RE-002-node115-alloc-call-closure/data.py
python3 research/work-items/RE-002-node115-alloc-call-closure/got.py
python3 research/work-items/RE-002-node115-alloc-call-closure/unwind.py
python3 research/work-items/RE-002-node115-alloc-call-closure/vtables.py
python3 tools/run_tests.py --only tests/test_alloc_call_closure_115.py
```
