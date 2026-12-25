# RE-001 #3906 · L1Map::remove for the ValidatorL1VoteAction map

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only. No gate change.

## Result

0x4ddc220–0x4ddc572 (850 bytes) is a new window. It equals rustc 1.95.0 ThinLTO
`L1Map<ValidatorL1VoteAction, Vote>::remove` outside its 6 relocation fields: 830 bytes raw equal,
826/826 outside the fields. Two clean builds give the same body.

## Source

The harness is the one of [RE-001-node115-alt-vote-maps](../RE-001-node115-alt-vote-maps/), copied unchanged
except for one line of [src/l1_map.rs](src/l1_map.rs): direct removal rechecks the tree size with
`Self::ENTRY_LIMIT / 2`, the rule that [src/node115-base/src/l1_map.rs](../../../src/node115-base/src/l1_map.rs)
already uses, instead of a fixed 32. For a 304-byte row `ENTRY_LIMIT` is 0, so the demotion disappears and the
code of node #115 has no tree-to-ring call here. The package is built with 4 codegen units, the count that
[RE-001-node115-harness-units](../RE-001-node115-harness-units/) uses for this harness (key votes4).

## Observations

- The four calls go to `BTreeMap::remove` 0x51d8160, `VecDeque::binary_search_by` 0x57fb150,
  `VecDeque::wrap_copy` 0x580e9f0 and `drop_in_place<ValidatorL1VoteAction>` 0x4dfaa10; the two GOT
  fields are memcpy. All four callees are registered windows of the same types. See [offline.log](offline.log).
- Rows are 0x130 = 304 bytes: a 176-byte key and a 128-byte value, as in RE-001-node115-alt-vote-maps.
- Controls: the unchanged harness at 4 units gives 1,262 bytes; with the change at 2, 3, 5 or 8 units
  `BTreeMap::remove` is inlined (1,163 bytes).

## Unknowns

- The 128-byte value is a layout stand-in; only its size is confirmed. The caller is not identified here.
- Helpers, data, unwind placement and whole-ELF identity remain open.

## Evidence

- Change types: non-ui
- Proof of change: [census.json](census.json), [bodies.bin](bodies.bin); id `node115-foundation-vote-action-remove-4ddc220`.
- Test results: [test_vote_action_remove_115.py](../../../tests/test_vote_action_remove_115.py).
- Runtime logs: [offline.log](offline.log).

## Reproduce from the repository root

```sh
p=research/work-items/RE-001-node115-foundation-vote-action-remove
python3 -B "$p/select.py" work/vote-action-remove
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 -B -m unittest tests/test_vote_action_remove_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

select.py fails unless the fresh census.json and bodies.bin equal the committed files. New code is MIT.
