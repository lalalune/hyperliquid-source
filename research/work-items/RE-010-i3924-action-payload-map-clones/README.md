# RE-010 #3924 · two derived Clone impls of Action payload structs that start with a BTreeMap (node #115)

Target: artifacts/node/115/hl-node, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static comparison only; the node binary is never run.

## Result

0x5153680 (113 B) and 0x5133470 (157 B), complete FDEs, compiled from main.rs and equal to the target outside
their relocation fields (0 non-relocation differences, 248 / 270 B raw-equal). They were on the action-dispatch-p02
part list by address; they are registered as action-wire because their only caller is the Action enum Clone.

## Observations

- Each body clones a BTreeMap at offset 0: an empty map gives a new map, otherwise it unwraps the root
  (unwrap_failed through GOT slot 0x64df830, Location 0x64a3eb8) and calls clone_subtree 0x523bda0. The
  remaining words are copied; the map goes through a stack temporary.
- Only caller of each: the big enum Clone 0x51f5970, for variant tags 0xba (0x5153680) and 0x8e (0x5133470).

## Inferences and unknowns

- Source shape: derive(Clone) on a struct whose first field is a BTreeMap, followed by one 8-byte field
  and, for 0x5133470, 0x48 more bytes of Copy data. The key and value types, the field names and the Action
  variants are unknown; the map types here are stand-ins and clone_subtree is a relocation field.
- The target needs codegen-units 1: with 16 the clone writes straight into the return slot (83 and 127 B).

## Reproduce

    python3 research/work-items/RE-010-i3924-action-payload-map-clones/verify.py           # replay
    python3 research/work-items/RE-010-i3924-action-payload-map-clones/verify.py --build   # rustc rebuild, must equal rebuilt.hex
    python3 -m unittest tests/test_action_dispatch_i3924_action_payload_map_clones_115.py

offline.log holds the commands and outputs behind every number above.
