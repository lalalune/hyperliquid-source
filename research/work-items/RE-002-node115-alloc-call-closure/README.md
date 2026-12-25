# RE-002: direct-call closure of the registered rust-alloc windows (partial)

- Component: rust-alloc dependency code. Issue: #11390 (part of #3929). Lead task: call-target closure.
- Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301, read as
  data and never executed.
- Claim status: inventory only. No window is registered, moved or retagged; no gate changes.
- Inputs: the registry at a928db3458 (refreshed three times, last at f0f08db722 on 2026-12-24; earlier a928db3458, b309127586; first run ee5c059493) and RE-001 `owners.tsv.gz`, pinned in [projection.tsv](projection.tsv);
  `.eh_frame` through `tools/fde_extents.py`; Capstone 5.0.7.

## Question

Which direct `call rel32` and `jmp rel32` destinations of the registered rust-alloc windows are themselves registered,
and who owns the ones that are not?

## Method ([closure.py](closure.py))

1. Take every node115 window whose `dependency` is `rust-alloc` (10,696 windows, 6,930,175 bytes, no two with the same
   extent). Decode each with Capstone and keep the 5-byte `call/jmp` with opcode `E8/E9` whose destination lies outside
   the window.
2. Classify each destination: start of a registered window (with its owner), inside a registered window, a PLT stub,
   an unregistered FDE start (owner, class and rule from `owners.tsv.gz`), or none of these.
3. Pin the registry and owner rows the result depends on in `projection.tsv`, so the check does not drift when other
   windows are registered. `--refresh` rebuilds it from the live registry.

Cross-check ([xcheck.py](xcheck.py), output in [offline.log](offline.log)): `objdump -d` over the whole binary, grepped
for direct calls and jumps to `0x2309b80`, `0x3d8e910` and `0x29f5860` and restricted to sites inside the pinned alloc
windows, gives 12 callers / 26 sites, 11 / 26 and 4 / 8, the same as [callees.tsv](callees.tsv).
[replay.sh](replay.sh) reruns every command of offline.log.

## Observations ([summary.json](summary.json))

| Destination kind | Targets | Bytes |
| --- | ---: | ---: |
| start of a registered window | 8,071 | |
| PLT stub | 1 | |
| unregistered FDE start | 345 | 417,898 |
| inside a window, or no FDE start | 0 | |

Every direct destination is a function start. Registered destinations by owner: rust-alloc 4,266, rust-core 3,415,
vendored-crates 152, rust-std 13, first-party components 225. At the first run (ee5c059493, 9,644 windows) 622
destinations (580,017 B) were unregistered.

Unregistered destinations by the RE-001 owner table:

| Owner (owners.tsv) | Functions | Bytes |
| --- | ---: | ---: |
| sysroot:alloc | 187 | 263,549 |
| unknown | 64 | 61,548 |
| first-party components (abci 1, assets 3, bridge 2, consensus 2, dex-registry 3, evm 1, exchange 3, foundation 7, info-api 2, node-runtime 4, orderbook 2) | 30 | 53,204 |
| sysroot:core | 61 | 33,990 |
| sysroot:std | 2 | 5,166 |
| crate:hashbrown | 1 | 441 |

## Inferences

- The direct-call closure of the registered alloc code is 95.9% registered by target count (8,072 of 8,417 including the
  PLT stub). The 187 sysroot:alloc and 61 sysroot:core destinations are the alloc and core work that the current alloc
  windows depend on directly; [callees.tsv](callees.tsv) ranks them by caller count for the part workers.
- First-party destinations are expected: library generics call out-of-line closures and element drops of the crate types
  they are instantiated for. They are not alloc work.

## Refresh at a928db3458 (2026-12-23)

replay.sh was rerun on a928db3458; its output is appended to [offline.log](offline.log). All five checks print OK
against the new projections. The tables above give the b309127586 numbers; the current ones are:

| Measure | b309127586 | a928db3458 |
| --- | ---: | ---: |
| rust-alloc windows | 10,696 (6,930,175 B) | 11,068 (7,333,440 B) |
| direct destinations | 8,417 | 8,899 |
| unregistered FDE destinations | 345 (417,898 B) | 112 (194,573 B) |
| of these sysroot:alloc | 187 (263,549 B) | 32 (61,978 B) |
| of these sysroot:core | 61 (33,990 B) | 16 (12,061 B) |
| of these unknown | 64 (61,548 B) | 18 (32,464 B) |
| of these first-party components | 30 (53,204 B) | 43 (81,722 B) |
| data objects referenced | 931 (27,566 B, 10,155 equal) | 946 (27,901 B, 10,177 equal) |
| GOT RELATIVE functions (unregistered) | 887 (8) | 903 (4, 9,148 B) |
| vtable slots / alloc functions named | 236 / 190 | 227 / 180 |
| unwind equal | 8,570 windows | 8,451 windows |

xcheck.py on a928db3458 gives 14 callers / 30 sites (0x2309b80), 12 / 28 (0x3d8e910) and 4 / 8 (0x29f5860), equal to
callees.tsv. The rest of the unregistered destinations: rayon 1 (1,182 B), sysroot:std 2 (5,166 B). The direct closure is 98.7%
registered by target count (8,787 of 8,899 including the PLT stub). The three most called unregistered destinations
are 0x2309b80 (unknown, 14 alloc callers), 0x3d8e910 (unknown, 12) and 0x5b1d0f0 (unknown, 10); all three are
allocated to other modules (rust-core and foundation part lists), so they are not on the alloc list.

Unwind: the survey files are unchanged (same digests), so the equal count can only move when windows are added or
retagged. Between the two projections 120 window starts left the rust-alloc set (retagged, withdrawn or replaced) and
492 joined it; equal fell by 119 (not traced per window), and
1,488 windows (1,038,750 B) were registered after the survey. The data-object equal counts still come from the
same objects.tsv.xz, whose harness list predates most alloc windows (see Data references).


## Refresh at f0f08db722 (2026-12-24)

replay.sh was rerun on f0f08db722 (444 commits after a928db3458); its output is appended to [offline.log](offline.log).
closure.py, data.py, got.py, unwind.py and vtables.py print OK against the new projections; xcheck.py prints the counts below.

| Measure | a928db3458 | f0f08db722 |
| --- | ---: | ---: |
| rust-alloc windows | 11,068 (7,333,440 B) | 11,087 (7,362,511 B) |
| direct destinations | 8,899 | 8,932 |
| unregistered FDE destinations | 112 (194,573 B) | 100 (167,008 B) |
| of these sysroot:alloc | 32 (61,978 B) | 28 (50,124 B) |
| of these sysroot:core | 16 (12,061 B) | 14 (10,911 B) |
| of these unknown | 18 (32,464 B) | 13 (18,047 B) |
| of these first-party components | 43 (81,722 B) | 42 (81,578 B) |
| data objects referenced | 946 (27,901 B, 10,177 equal) | 948 (27,981 B, 10,177 equal) |
| GOT RELATIVE functions (unregistered) | 903 (4, 9,148 B) | 905 (5, 9,929 B) |
| vtable slots / alloc functions named | 227 / 180 | 227 / 180 |
| unwind equal | 8,451 windows | 8,451 windows |

xcheck.py on f0f08db722 gives 14 callers / 30 sites (0x2309b80), 12 / 28 (0x3d8e910) and 4 / 8 (0x29f5860), equal to
callees.tsv. 0x2309b80 and 0x3d8e910 are now registered (component action-wire). The rest of the unregistered destinations:
rayon 1 (1,182 B), sysroot:std 2 (5,166 B). The direct closure is 98.9% registered by target count (8,832 of 8,932 including
the PLT stub). The most called unregistered destinations are 0x3916cd0 (sysroot:core, 6 alloc callers, 1,450 B),
0x29f5860 (sysroot:alloc, 4, 1,222 B) and 0x51c3c40 (unknown, 3, 470 B). Owner classes come from owners.tsv.gz and are leads,
not ownership. Unwind: 1,507 windows (1,067,821 B) were registered after the survey; the equal count is unchanged.
## Data references ([data.py](data.py), [data-summary.json](data-summary.json), [data-refs.tsv](data-refs.tsv))

Question: which data objects do the registered rust-alloc windows reference RIP-relatively, and how many of their bytes
does the [data-object partition](../RE-002-node115-data-objects/README.md) already mark equal to a build?

Method: decode the same pinned alloc extents with Capstone detail and keep every RIP-relative memory operand whose
address lies in `.rodata`, `.data.rel.ro` or `.data`. Map each address to the partition object that holds it. The object
rows used are pinned in [data-projection.tsv](data-projection.tsv) with the digest of the `objects.tsv.xz` they came from.

Observations: 931 distinct addresses, each inside one object (none outside the partition). 931 objects, 27,566 bytes,
10,155 of them equal to a build. Objects whose only owner is rust-alloc: 408 objects, 11,583 bytes, 3,872 equal.

| Kind (rust-alloc only) | Objects | Bytes | Equal |
| --- | ---: | ---: | ---: |
| panic location | 220 | 5,280 | 1,536 |
| text, referenced | 113 | 4,440 | 1,365 |
| jump table | 48 | 864 | 292 |
| Rust vtable | 22 | 784 | 480 |
| binary data, referenced | 4 | 199 | 199 |
| constant loaded by code | 1 | 16 | 0 |

Shared objects (also used by other owners): 523 objects, 15,983 bytes, 6,283 equal; see `data-summary.json`.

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

Observations: 41,819 sites use RELATIVE slots and 13,464 use GLOB_DAT slots (imports). 9,249 register-indirect and 301
other memory-indirect calls are counted but not followed. The RELATIVE slots hold 887 distinct functions: 879 are
registered window starts (rust-core 481, rust-alloc 358, vendored-crates 15, native-libraries 10, rust-std 7, first-party 8),
and 8 are unregistered FDE starts (10,384 bytes: unknown 4, chrono 1, std 1, assets 1, action-wire 1).

## Unwind records ([unwind.py](unwind.py), [unwind-summary.json](unwind-summary.json), [unwind-open.tsv](unwind-open.tsv))

Method: join the rust-alloc windows of the live registry (pinned in [unwind-projection.tsv](unwind-projection.tsv), one row
per start) with the bulk unwind comparison
[RE-002-node115-unwind-comparison](../RE-002-node115-unwind-comparison/README.md): its results.tsv gives equal, padding
or call-site-ranges per rebuilt start, its open.tsv names registered windows it did not rebuild and why. Windows in
neither are checked against the FDE table of the node. No build is run here.

Observations: 10,696 alloc windows (6,930,175 B). The survey files are the same as at the first run (same digests).

| Status | Windows and bytes |
| --- | --- |
| unwind record equal | 8,570 windows, 5,278,085 B |
| equal except end-of-object padding | 30 windows, 30,593 B |
| call-site ranges differ (0x1542210) | 1 windows, 275 B |
| survey did not build the packet (open:not-built) | 912 windows, 895,343 B |
| survey build failed (open:build-failed) | 130 windows, 76,585 B |
| survey bound another build (open:other-build) | 57 windows, 41,128 B |
| registered after the survey, one complete FDE | 996 windows, 608,166 B |

unwind-open.tsv lists every window that is not equal, with the survey packet that holds it. The largest not-built
groups are RE-002-node115-btree-owned-values (23 windows, 76,435 B), the two hashbrown residual split links
(32 windows, 123,605 B) and RE-002-node115-alloc-ring-row-units (73 windows, 57,535 B).

Inference: no alloc window has a known unwind difference other than the one call-site-range case the survey already
explains (codegen-unit split). The remaining 2,095 windows are not compared, not shown different. Closing them is a
rerun of the survey tool over those packets, not new reverse engineering.

## Data that names alloc code ([vtables.py](vtables.py), [vtable-summary.json](vtable-summary.json), [vtable-refs.tsv](vtable-refs.tsv))

Method: every `R_X86_64_RELATIVE` relocation outside `.got` whose addend is the start of one of the 10,696 alloc windows
in unwind-projection.tsv is a slot in data that names alloc code. Each slot is placed in its object from
RE-002-node115-data-objects (objects.tsv.xz; rows and digest pinned in [vtable-projection.tsv](vtable-projection.tsv)).

Observations: 236 slots, all in `.data.rel.ro`, name 190 alloc functions; 0 slots lie outside a known object. The
slots sit in 185 Rust vtables (8,440 B, 2,984 B equal per the data-object partition) and 4 function pointer tables
(192 B, 0 equal). 128 of the 189 objects have no equal byte yet. vtable-refs.tsv lists every object with its
owners column from the partition, the number of alloc slots and the alloc functions named.

Inference: the vtable bytes are compared by RE-002-node115-data-objects, whose harness list predates most alloc windows
(see the data reference section). A rerun with the alloc harnesses is expected to raise the equal bytes; not done here.
Owners such as `(uncompared function)` mean another slot of the same vtable is still open.

## Unknowns

- Register-indirect calls (vtables, closures through `call reg`) are not followed.
- The 64 unknown destinations have no owner in the RE-001 table. Their owner is not established here.
- Owner labels of unregistered destinations come from `owners.tsv.gz` as pinned; they are leads, not proof.

## Reproduce

```
python3 research/work-items/RE-002-node115-alloc-call-closure/closure.py
python3 research/work-items/RE-002-node115-alloc-call-closure/closure.py --refresh
python3 research/work-items/RE-002-node115-alloc-call-closure/data.py
python3 research/work-items/RE-002-node115-alloc-call-closure/got.py
python3 research/work-items/RE-002-node115-alloc-call-closure/unwind.py
python3 research/work-items/RE-002-node115-alloc-call-closure/vtables.py
python3 research/work-items/RE-002-node115-alloc-call-closure/xcheck.py
bash research/work-items/RE-002-node115-alloc-call-closure/replay.sh   (rewrites the outputs from the live registry)
python3 tools/run_tests.py --only tests/test_alloc_call_closure_115.py
```
