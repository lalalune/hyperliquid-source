# RE-002: direct-call closure of the registered rust-alloc windows (partial)

- Component: rust-alloc dependency code. Issue: #11390 (part of #3929). Lead task: call-target closure.
- Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301, read as
  data and never executed.
- Claim status: inventory only. No window is registered, moved or retagged; no gate changes.
- Inputs: the registry at ee5c059493 and RE-001 `owners.tsv.gz`, pinned in [projection.tsv](projection.tsv);
  `.eh_frame` through `tools/fde_extents.py`; Capstone 5.0.7.

## `uestion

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

## Unknowns

- Indirect calls (GOT slots, vtables, `call reg`) are not followed; data references (RIP-relative loads of `.rodata` and
  `.data.rel.ro`) are not classified. Both are open closure work for this dependency.
- The 178 unknown destinations have no owner in the RE-001 table. Their owner is not established here.
- Owner labels of unregistered destinations come from `owners.tsv.gz` as pinned; they are leads, not proof.

## Reproduce

```
python3 research/work-items/RE-002-node115-alloc-call-closure/closure.py
python3 research/work-items/RE-002-node115-alloc-call-closure/closure.py --refresh
python3 tools/run_tests.py --only tests/test_alloc_call_closure_115.py
```
