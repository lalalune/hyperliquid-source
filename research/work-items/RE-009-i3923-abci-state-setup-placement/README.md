# RE-009 · ABCI state setup placement (#3923, #3910)

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Read as data only. New code is MIT.

The [original Rust comparison](../RE-009-i3910-storage-dec25-state-setup/README.md)
covers the complete 2,701-byte function at `0x548ce30..0x548d8bd`.
It matched 2,667 bytes before placement. Nine displacements span 36
bytes and 34 bytes differ. The placed candidate matches all 2,701 bytes
with no masks. It replaces the same interval, keeping the unplaced body
and relocation record under `prior_candidate`.

## Replay

From the repository root run
`python3 -B research/work-items/RE-009-i3923-abci-state-setup-placement/place.py`
and `python3 -B tools/run_tests.py tests --only tests/test_abci_state_setup_placement_115.py tests/test_storage_i3910_dec25_state_setup_115.py`.

Starting from the original unlinked object bytes, resolve seven GOTPCREL
references from the node's dynamic relocations. For memcpy look up its
import by name. For the internal functions require a unique GOT slot with
the recorded relative addend. The two PLT32 fields use the recorded drop
and unwind destinations directly. Each signed displacement is the resolved
address minus the address immediately after its field. No displacement is
copied from the target function. Only after placement do we compare the
whole body and rerun the upstream verifier.

The original packet derives destinations from #115. In particular the
drop symbol in the object has length prefix 78 while the original known
address table spells it with 73. This replay binds the emitted name to
the recorded destination explicitly. These are node-specific layout
inputs, not independently recovered link order or proof of callee behavior.
The Rust layout stand-ins and type uncertainties remain. No acceptance
gate, owner or coverage denominator changes.
