# RE-008 · #3928 · Current stake by active owner

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Slice C. All coordinates are ELF virtual addresses. This closes the
384-byte body 0x4224130..0x42242b0 left open in the
[high-address audit](../RE-008-i3928-stake-pretty-115/README.md).
It was absent from all registry shards on 120f098905.

## Observations

The call at 0x41f9822 supplies a 32-bit selector and a state reference
through slot 0x64e8d10. At 0x4224150 the projection forwards the state
twice to 0x4224b30 through the same slot 0x64e8d08 used by the reward
guard at 0x422c3c0. The return is a temporary map. The projection
takes the tree or two ring spans of the map at state+16, stores
the state and temporary map references at stack +104 and +112,
and calls a vector collector followed by a sorted map constructor.

At 0x3daca7e the collector advances by 40 and at 0x3daca86 selects
the pair's value at +24. Both 0x3dacaad and 0x3dacc83 read the
second word of the value. The first call at 0x3dacad4 reaches the
[active signer predicate](../RE-008-i3928-active-signer-filter-115/).
The later loop repeats the profile and membership checks inline.
The accepted row retains the owner and that second word. The tree
path reads the same word through the iterator's value pointer.

We infer an owner-to-current-stake projection filtered by active
signer membership. The names follow the [stake layout](../../../src/node115-staking/src/delegation.rs)
and [signer projection](../../../src/node115-staking/src/snapshot/membership.rs).
The 16-byte prefix models the row limit. Its contents are opaque
here. Only the borrowed prefix and the map are modeled. The active
weight builder and profile lookup are external Rust call boundaries.
The tests supply both using synthetic state.

## Comparison

The initial unwrapped map result gave 352 bytes. Wrapping the output
gave 380 bytes. Separating the row iterator from the storage enum as
in the [staking writers](../RE-008-i3928-stake-writers-115/probe.rs)
also reproduced the extra register move in the tree arm. The compiler
then emitted the full 384 bytes. No linked code or address is fed into
the build. The only excluded bytes are the eight zero-filled four-byte
RELA fields below, each with addend -4. The FDE references no literals
or jump tables.

| Field offset | Type | Binding |
| --- | --- | --- |
| 0x22 | GOTPCREL | active weights via 0x64e8d08 to 0x4224b30 |
| 0xf8 | PLT32 | vector collection 0x3daca10 |
| 0x10a | PLT32 | sorted map construction 0x3cc5980 |
| 0x13b | PLT32 | tree drop 0x392cc20 |
| 0x153 | GOTPCREL | sized release via 0x64df4a0 to 0x635de30 |
| 0x16e | PLT32 | map cleanup 0x42311a0 |
| 0x176 | PLT32 | _Unwind_Resume PLT 0x63f0a50 via JUMP_SLOT 0x64ee178 |
| 0x17c | GOTPCREL | panic in cleanup via 0x64df4c0 to 0x1680cab |

The verifier follows compiler symbols to the collection loop, the
actual FnMut adapter, the constructor, tree drop and cleanup. It checks
the adapter and cleanup against the existing windows and checks the
constructor solely to bind the call. No additional spans are registered.
The 17 distinct symbols across those comparisons have distinct
destinations. Construction uses the [stable last-wins policy](../RE-008-node115-staking-identity-batch-25/README.md).
The compile-only [allocator](allocator.rs) uses the sized-release ABI
of the [upper map drop probes](../RE-001-node115-upper-l1map-drop-variants/tail-bindings/vector-branches/probe.rs).

The vector collector has a separate Map::try_fold in the object.
The target inlines more of that loop. The verifier checks both calls
to try_fold, the stride, value offset, stake load and link to FnMut.
The 845-byte tree drop is checked for its four release fields only.
The shared error destructor has a layout model as documented with the
predicate. No credit for dependencies, their transitive data, the
original build graph, exception metadata or full staking identity.

## Evidence

- Change types: non-ui
- Test results: Python 3.12, pyelftools 0.33, GNU objdump (-d -Mintel) and ar 2.42, rustc 1.95.0, edition 2024, opt-level 3, 16 codegen units, checked overflow. Tests cover both input storage forms, 0/1/64/65 accepted rows, extreme current stakes, missing profiles, signer misses, zero weights and repeated keys. Only the reconstruction runs.
- Proof of change: [records.json](records.json) retains the source digests, comparisons and bindings. [body.bin](body.bin) stores the unlinked section. 354/384 bytes equal raw, 352/352 outside relocations.
- Runtime logs: [offline.log](offline.log) records two builds, both equal-code variants, each symbol and displacement control, an opcode flip and pytest. Substituting minimum stake leaves even the caller's RELA entries identical. The build check rejects the changed load at try_fold+0x9d. Changing the weight provider leaves the code identical and fails the symbol check.

```sh
p=research/work-items/RE-008-i3928-current-stakes-115
python3 "$p/verify.py" --rebuild
python3 -m pytest -q -s "$p/test_projection.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The weight builder itself (0x4224b30) and reward distribution remain
open. This removes one lead from the saved high-address inventory.
