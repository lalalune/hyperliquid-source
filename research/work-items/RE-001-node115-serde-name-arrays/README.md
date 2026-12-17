# RE-001: which Serde name arrays does node #115 contain?

- Components: all that decode named records. Issue: #3929.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation for arrays, names and references. No gate, window or ownership changes.

Serde's derived `Deserialize` code holds each type's field or variant names in one constant array and passes it
to deserializers and error builders. The array gives the wire names, their order and their aliases directly.

## Result

| | |
| --- | ---: |
| Functions that pass such an array | 2,229 (2,589,375 bytes) |
| Arrays | 836 |
| Distinct name lists | 308 |
| Lists that a type or string list in `src/` has, in the same order | 227 |
| Lists that none has | 81 |

[arrays.tsv](arrays.tsv) has every array, [sites.tsv](sites.tsv) every reference and
[unmodelled.tsv](unmodelled.tsv) the 81 lists. 794 of the functions (1,864,614 bytes) had no registered window
at `15821c9e1`.

## What it corrected

Five enums in `src/node115-alt-trading-action-serialize` had their variants in another order than the target's
arrays. Correcting them matched [28 more functions](../RE-010-alt-action-serializers/README.md#what-the-code-shows-about-the-source).
No other order conflict was found.

## Leads

Sixteen of the 81 lists contain names that appear nowhere in `src/`. The largest first-party ones:

| Array | Count | Some of the names |
| --- | ---: | --- |
| 0x6432998 | 22 | order kinds: `limit`, `market`, `takeProfitMarket`, `closeForVaultWithdrawal`, `borrowLendLiquidation` |
| 0x6432e00 | 20 | resting order: `prev_key`, `next_key`, `is_position_tpsl`, `resting_sz`, `orig_sz`, `priority_rate` |
| 0x643b0a0 | 19 | clearinghouse: `meta`, `user_states`, `oracle`, `total_net_deposit`, `total_non_bridge_deposit` |
| 0x6440998 | 13 | spot deployment: `deployer`, `spec`, `spots`, `deploy_time`, `deploy_gas_wei`, `seeded_usdc` |
| 0x644d548 | 6 | gas auction: `bucket_guard`, `start_gas_wei`, `end_gas_wei`, `token`, `min_gas` |

The labels before the colons are mine. Other packets may already describe some of these records.

## Method

An entry is a relocated pointer into `.rodata` and a length of 1 to 80, and its bytes are one identifier. A
reference is a `lea` of an array into an argument register with a constant in the next one:
`rdi`/`esi`, `rsi`/`edx`, `rdx`/`ecx`, `rcx`/`r8d` or `r8`/`r9d`. The constant is the last one set before the next
call or branch, at most 12 instructions away.

Two results support the lengths, and the scan does not enforce either: every array has one length at all of its
references, and no array runs into the next.

## Limits

- Arrays passed in another way, for example on the stack, are missing. So are types without named fields, and
  hand-written decoders. The count is a lower bound.
- Any constant list of identifiers passed as a slice is included, Serde or not.
- The comparison with `src/` reads Rust as text. It cannot see macros or hand-written visitors, so a listed
  type may be handled in another form. Equal names do not show that two types are the same.
- A function can hold several types' arrays after inlining. Component ownership is not derived here: lists do
  agree with registered components, but those labels may come from the same names.

## Reproduce

```sh
P=research/work-items/RE-001-node115-serde-name-arrays
python3 $P/census.py                 # recheck the stored records from instruction bytes
python3 $P/census.py --scan          # decode .text again; needs Capstone
python3 $P/source_lists.py           # compare with the current src/
python3 tests/test_serde_name_arrays_115.py
```

`source_lists.py` reads the current tree, so the split of 227 and 81 will change as source is added. Output is in
[offline.log](offline.log). Nothing here runs the captured node.

Change types: non-ui.
