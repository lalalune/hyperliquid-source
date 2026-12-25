# RE-001-node115-five-json-field-keys: `serialize_field` functions compiled with their real field name

- Components: `staking` (#3928) and `vaults` (#3925). Part of each; none is finished by this. The code is the published crate serde_json, so the
  rows stay tagged `vendored-crates` and give no first-party credit.
- Target: Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. It is read as data and never run.
- No gate is requested or changed. No byte count changes: every window was raw-equal before and is raw-equal now.

## Question

serde_json writes a struct field with a function that holds the field name as a constant. The code depends only on the length of the name.
RE-005-node115-wave20-serde-json-b-census compiled these functions with synthetic names of the right length, and the link packets on top of it
say that the key contents remain unproven. Do the functions equal #115 when they are compiled with the name that #115 holds?

## Result

For 25 of the 40 windows yes: code, length and name are equal, and the rows get this source. The old rows are kept whole as `prior_candidate`.

| field name | component | copies in `.rodata` | windows |
| --- | --- | ---: | --- |
| `allowed_validators` | staking | 11 | 0x282cb70, 0x37ba420, 0x5209bd0 |
| `disabled_node_ips` | staking | 8 | 0x2ce51d0, 0x3d2d5a0, 0x5671db0 |
| `native_token_reserve` | staking | 8 | 0x5670570 |
| `retired_signers` | staking | 8 | 0x2ce5880, 0x3d2c550, 0x56721d0 |
| `user_states` | staking | 28 | 0x2ce4510, 0x3d2c0d0, 0x5672580 |
| `user_states` | vaults | 28 | 0x293aa20, 0x44f43b0, 0x4e0aa50 |
| `validator_to_profile` | staking | 8 | 0x2ce5b70, 0x3d2b970, 0x5671790 |
| `validator_to_staged_rewards` | staking | 8 | 0x2ce4620, 0x3d2bc90, 0x5672760 |
| `validator_to_state` | staking | 10 | 0x2ce4d40, 0x3d2c2a0, 0x56712d0 |

What is shown and what is not, per operand of the 55 bytes:

- +11, the field name: compiled from the harness and compared with the text that #115 holds at the address. The name itself was **read from
  #115**, and so was the address; that it is this copy of the text and not another one is not shown here.
- +21 (the call of `serialize_entry`) and +46 (the slot of the error constructor): **filled from #115** and not shown to be right here. The value
  types of the harness are stand-ins; nothing is claimed about the real ones.

## Not repaired: 15 windows

The indenting form of 201 bytes was not produced: `delegations` (0x2ce58c0, 0x3d2bf80, 0x5672470), `relationship` (0x293add0, 0x44f4760,
0x4e0afa0), `jailed_signers` (0x2ce4720, 0x3d2da50, 0x5672030), `pending_withdrawals` (0x2ce4ae0, 0x3d2b860, 0x5671df0) and
`distribute_reward_bucket_guard` (0x2ce4f60, 0x3d2d010, 0x5670be0). In #115 `serialize_entry` is inlined there and the key writer is not. Tried
without success: 1, 2, 3, 4, 5, 8 and 16 codegen units, a second caller per field, and one module per struct (not every combination). These rows
keep their synthetic names.

## Files

- [harness/gen.py](harness/gen.py) writes `harness/src/main.rs`. `keys.o.xz` is the object of the one codegen unit that holds the functions.
- [windows.tsv](windows.tsv): window, field name, component, row. [comparison.json](comparison.json) and `placed.bin`: records and placed bodies.

## Reproduce

```sh
cd harness && python3 -B gen.py && RUSTFLAGS="-C save-temps -C linker=true --remap-path-prefix=$HOME=~" \
  cargo +1.95.0 build --release --target x86_64-unknown-linux-gnu --offline    # `linker=true`: only the objects are needed
python3 -B research/work-items/RE-001-node115-five-json-field-keys/repair.py --check
python3 -m unittest tests/test_five_json_field_keys_115.py
```

[offline.log](offline.log) is the output of `--check`. Controls that must be refused: a synthetic name, another field name of the same length, a
flipped byte outside the operands, a window moved by 16 bytes.
