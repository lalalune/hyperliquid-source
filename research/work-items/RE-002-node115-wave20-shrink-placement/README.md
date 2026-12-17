# RE-002 · VecDeque shrink guard ambiguity in Wave 20

This [finite comparison](finite-comparison.json) keeps all 199
`VecDeque::shrink_to` FDEs in the
[Wave 20 B census](../RE-001-node115-wave20-unattributed-b-census/)
outside independent placement credit. Linux x86-64 node #115 has SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The original ID list is from `89c90ff4a905403e50b34e2b739516c263c65c4d`.

## What the compiler predicts

The [replay](rebuild.py) recovers each original Rust 1.95.0 release
ThinLTO shrink function and its exact source relocation table. Seven
fields per caller can be placed from the independently verified allocator
and handle_error helpers, named memory imports and unwind PLT stub in
the [growth replay](../RE-002-node115-vecdeque-growth-link/rebuild.py).
The remaining direct call references a drop guard for the corresponding
layout. Its compiler section has only memcpy and memmove relocations.

For each of 12 guard symbols the replay checks every .text FDE of the
right size, rebuilding its complete unmasked bytes at that address from
the named import slots. Each guard has 9–57 exact placements, with 327
placements across the 12 searches. No source witness selects among
those copies. Each shrink FDE is rebuilt once per admissible guard,
with displacement equal to the binding minus four minus the field VA.
The 7,052 trials use only zeroed compiler fields. Each candidate set
is generated before comparing its caller and no target displacement
is transplanted.

## Finite results and negative controls

All 199 sets have exactly one raw match, covering 69,959 bytes, up from
64,294 prior raw equal positions. The [search output](finite-code.bin)
uses the selected result. Each selected guard is distinct and already
reproduced in the [drop packet](../RE-002-node115-wave20-alloc-drop-link/).
Their code receives no further credit. Substituting another exact copy
of the same guard causes every caller to fail, changing 772 positions.
Original type identities, the independent guard-to-caller mapping
and whole-ELF equivalence remain open.

## Offline replay

```sh
packet=research/work-items/RE-002-node115-wave20-shrink-placement
python3 -B "$packet/rebuild.py"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

The clean locked B release build and the earlier B verifier output were
replayed with `--deps` specifying x86_64-unknown-linux-gnu/release/deps.
Both produced the same evidence with GCC 16.2.1 and 13.3.0 used for the
C wrapper probe. No captured program ran. The Rust instructions retain
the [Rust copyright](../RE-002-node115-std-census/rust-COPYRIGHT)
and [MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).
