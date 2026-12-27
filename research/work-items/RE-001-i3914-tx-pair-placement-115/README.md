# Transaction pair formatter placement (#3914)

At 0x4d99670..0x4d99a35 in Linux node #115 the stored Rust object
matches 875 of 965 bytes before placement. All 873 bytes outside
its 23 relocation fields already agree. This experiment predicts the
fields before comparing the result with the formatter. All 965 bytes
then agree. The registry retains the original candidate and field list.

## How to replay

From the repository root with the pinned #115 artifact available, run

```sh
python3 -B research/work-items/RE-001-i3914-tx-pair-placement-115/verify.py
python3 -B tools/run_tests.py tests --only tests/test_tx_pair_placement_115.py
```

The input is the compiler object slice from RE-001-node115-tx-hash-pair-debug.
Only offset, kind, addend and symbol are taken from the source field list.
The observed addresses, slots and referents in that packet are excluded.
The test blanks the target body before resolving the fields and checks
that the same result is obtained.

| Operand | Resolution rule |
| --- | --- |
| Tuple punctuation and formatting table | Identical anonymous compiler symbols in the neighboring CSigner pair formatter at 0x4d99a50 |
| Two-byte format string | Digest of the c0 00 literal in RE-005-i3907-serialization-diagnostic-objects |
| Reference and value formatters | Nearest registered ConsensusTxHash debug body for the corresponding type |
| Runtime and library calls | Rust symbol in a registered function label, ignoring the legacy crate hash, then its unique relative relocation inside .got |
| memcpy | Dynamic GLOB_DAT import in .got |

The linker writes signed little-endian S + A − P into each disjoint
zero placeholder. For GOT calls S is the slot address. All addends
are −4. The measured #115 peer, registry and dynamic relocations make
this target-assisted placement. It does not reproduce the original
link independently, add a function, prove ownership or change any
acceptance gate. The experiment does not rebuild or execute the probe
or the captured node.
