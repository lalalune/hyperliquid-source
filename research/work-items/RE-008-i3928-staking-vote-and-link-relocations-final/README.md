# RE-008 #3928: destinations of the relocation fields of `0x3691520` and `0x469fe90`

- Component: `staking` (part of #3928). Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
- Question: the vote step of the validator L1 vote tracker ([match](../RE-001-node115-staking-l1-vote/README.md)) and the link confirmation
  ([match](../RE-001-node115-staking-link-confirm/README.md)) equal #115 only outside their relocation fields. Where does each field lead, is it an operand that its relocation type allows, and what
  has our own object there?

## Result

All 60 fields have a recorded destination, pass the rules of the [engine](../RE-001-node115-relocation-engine/README.md) and are filled in [placed.bin](placed.bin). None is open, none is refuted.

| Window | Bytes | Fields | Predicted without reading the field | **Read from #115** |
| --- | ---: | ---: | ---: | ---: |
| `0x3691520` | 2,964 | 44 | 10 | **34** |
| `0x469fe90` | 1,114 | 16 | 6 | **10** |
| both | 4,078 | 60 | 16 | **44** |

The rows count as raw-equal by the decision of the project owner of 2026-12-17 on filled fields. Before, 2,805 and 1,050 bytes were raw-equal. The rows that stood there are kept as `prior_candidate`.
Predicted are the imports (`memcmp`, `memcpy`, `_Unwind_Resume`), the allocator, `handle_error` and three panic functions of core.

What our compiled object has at the 44 places that were read ([operands.tsv](operands.tsv), one row per field):

| Our object | `0x3691520` | `0x469fe90` |
| --- | ---: | ---: |
| the same: equal text, number or table, or a callee that is equal outside its own fields | 12 | 10 |
| a library function whose name says the same (chrono `overflowing_add_signed`, `add_days`; core `panic_const_sub_overflow`) | 3 | 0 |
| a **stand-in callee**: only the signature is ours | 8 | 0 |
| a callee compiled from another type or in another form; it differs from #115 | 8 | 0 |
| a panic Location, which was not compared | 3 | 0 |

- **Stand-in callees of `0x3691520`:** `0x3f0ed80` `0x3f0e380` `0x3f0e460` (signature tracker), `0x3cc87b0` (map entry), `0x4224b30` `0x3c3f5a0` `0x4224130` (staking state), `0x15ed960` (duration from seconds).
- **Other type or form:** `0x37cb3c0` (map iterator), `0x36dfda0` (drop of the action, four calls), `0x392cc20` (drop of a map), `0x3f1a030` (`insert_entry`), `0x36de560` (drop of the weights).
  For these 16 fields the packet shows which function #115 calls there, not that our source calls the same one. Each of these functions has a matching window of its own in the registry.
- **A jump of ours.** At +1765 the node calls the search `0x4553fd0` directly. Our object calls `position`, five bytes that jump to a search equal to `0x4553fd0`. The filled field leads to the search itself, so the
  stored body has the call of the node and leaves out that jump. How the node's source comes to a direct call here is not explained.
- The three Locations are base/src/l1_map/entry.rs:64:17, core accum.rs:204:1 and core filter.rs:243:17.

## Limits

- **44 of the 60 values were read from #115.** For them a destination is recorded and possible for the relocation type. That is no proof that the original source names the same function or text.
- The texts of both functions were read from #115 as well (READMEs of the matches).
- No gate is changed. No code byte outside a relocation field is changed.

## Evidence

- Change types: non-ui
- Test results and proof: [offline.log](offline.log); a flipped code byte, a moved destination, a wrong relocation type, a shifted field and a moved witness are refused.
- Runtime logs: [offline.log](offline.log). Static comparison only. The node was not run.

```sh
P=research/work-items/RE-008-i3928-staking-vote-and-link-relocations-final
python3 -B $P/rebuild.py --check
python3 -B $P/rebuild.py --self-test
python3 -B $P/operands.py --check
python3 tools/run_tests.py --only tests/test_staking_vote_and_link_relocations_115.py
```

[previous.json](previous.json) and [witnesses.json](witnesses.json) pin the rows and the evidence that were used; [comparison.json](comparison.json) has per field
`[offset, type, addend, operand address, final destination, class, basis, check]`.
