# Consensus object placement on #115

RE-008, issue #3926. Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The six previously registered Rust objects agree outside all 51 four-byte
compiler fields. This replay uses the original bytes, offsets, relocation
kinds and addends. It does not take the measured target or slot values from
the six original field records. The six function bodies can be withheld
until the final comparison. [roles.json](roles.json) makes the build-specific
callee assignments explicit. They were selected using prior observations of
this same node. This is target-assisted placement, with no claim of independent
linking, recovered helper behavior or acceptance.

| Original object | Start | Fields | Before | Placed |
| --- | --- | ---: | ---: | ---: |
| [Action fold](../RE-008-node115-jail-actions-fold/) | 0x294af20 | 6 | 496 | 519 |
| [Timeout search](../RE-008-node115-consensus-timeout-search/) | 0x294bd80 | 8 | 750 | 782 |
| [Validator configuration visitor](../RE-008-node115-validator-config-visit-seq/) | 0x480e170 | 7 | 659 | 686 |
| [Traced link queue](../RE-008-node115-traced-link-send/) | 0x57e77f0 | 9 | 745 | 771 |
| [Owner payload collection](../RE-008-node115-payloads-by-owner/) | 0x5ba4680 | 9 | 761 | 793 |
| [Vote tracker entry](../RE-012-i3927-node-runtime-1226-peers/) | 0x2cc00c0 | 12 | 478 | 525 |
| Total | | 51 | 3889 | 4076 |

## Binding checks

* Seventeen calls use registered FDE starts. Thirteen fields use the unique
  GOT slot of a registered function. Check both the extent and target digest
  of each selected helper. For example, tracker operands +209 and +273 refer
  to [round insertion](../RE-001-i3914-round-insert-115/) and pruning in
  that order. No helper changes ownership.
* Twelve imports use dynamic symbols for memcpy and memcmp or the PLT jump
  through the _Unwind_Resume relocation. One other call uses the unique GOT
  slot for the **unregistered** 636-byte helper at 0x38d9c60. Its address is
  a measured input from the fold packet. The external call is opaque.
* Eight data operands use five tracker fields and three visitor fields.
  The build-mode initializer identifies the writable cell. Addend 20 at
  +64 and +459 refers to the word 24 bytes into it. The method pointer of
  the Once table identifies the table and the adjacent once.rs location.
  The preceding visitor at 0x480e060 supplies a reference to the serde
  overflow location. Check the source filename, line, column and panic slot.
  Of four description copies choose the closest to that location. Then
  select the closest of 47 formatter tables with the required method, size
  and alignment. Both proximity rules are heuristics specific to this build.

Each output operand is signed little-endian S + A − P. All other bytes
come from the stored objects. The old registry rows remain under
`prior_candidate`. No function count or gate is changed.

## Offline replay

With the pinned capture installed as data, run from the repository root.

```sh
python3 -B research/work-items/RE-008-i3926-consensus-placement/verify.py
python3 -B -m unittest discover -s tests -p test_consensus_placement_115.py
```

The replay performs no signing, network operation or execution of captured
code. The tests deny reads of all six target ranges before comparison,
swap the round helpers and reject missing, ambiguous and changed inputs.
