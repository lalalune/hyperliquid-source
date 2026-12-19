# Which branch changes for the 96-byte map rows?

RE-001 / #3906 / foundation / rust-core. Linux x86-64 node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The two drops at 0x1da9ac0 and 0x1daa7e0 have separate callers
0x1dd1f80 and 0x1dc6700. Each passes the same stack slot at +120
from two cleanup sites. The map starts at offset 24. Negating its
first word selects the tree on overflow. The next niche selects
the boxed error. The remaining path tests deque capacity.

The [prior map result work](../RE-001-node115-json-map-result-drops)
supplies the layout hypothesis and 40-byte control at 0x1d9bf00.
Changing the value from four to eleven u64 words changes two bytes
outside relocations, at 129 and 133. The allocation multiplier
changes from 40 to 96. The tree drain also changes destination,
from 0x2444fa0 to 0x2442070. Both iterator helpers are registered.
The present build does not reproduce their complete bodies. The
verifier checks their boundaries and bindings only.

The error arm still calls 0x1daeb80 and frees 40 bytes. Its modeled
Code drop matches the 242-byte helper outside relocation fields.
The error representation, prefix and key/value types are layout
representatives. No caller, iterator or error helper is registered
again. No concrete application type or first-party credit is claimed.

Run from the root with Rust 1.95.0, x86_64-unknown-linux-gnu, Capstone
and the indexed artifact available.

    python3 research/work-items/RE-001-i3906-map-result-width/verify.py
    PYTHONPATH=tests python3 -m unittest test_map_result_width_115

Across both complete 246-byte FDEs, 458/492 bytes match raw and
452/452 match outside the ten compiler fields. Every destination
is checked separately. The verifier mutates all 492 bytes in turn.
