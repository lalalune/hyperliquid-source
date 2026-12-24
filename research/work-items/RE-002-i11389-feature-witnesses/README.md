# RE-002 node #115: byte witnesses for six cargo features of serde_json and clap (#11389, partial)

- Component: vendored-crates. Issues: #11389 item 4 (features against the build records), #11387 (version and feature table).
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Static reading of the ELF only. Nothing is executed. No window is registered and no gate is requested.

## Result

`probe.py` decides six features from bytes of the node. It writes `features.tsv`, and `probe.py --check` reproduces that file.

| Crate | Feature | State | Witness in the node |
| --- | --- | --- | --- |
| serde_json 1.0.151/152 | `raw_value` | on | `$serde_json::private::RawValue` occurs twice. It is the TOKEN in `raw.rs`, whose module only exists under `cfg(feature = "raw_value")`. |
| serde_json | `preserve_order` | on | `Map::deserialize_any` at `0x4e28680` computes the entry end with `imul rcx,rbx,0x68`, and `drop_in_place<Value>` at `0x148a610` steps Values by `0x48` and entries by `0x68`. A 72-byte Value and a 104-byte `indexmap::Bucket<String, Value>` (hash 8 + key 24 + value 72) only exist when Map is an IndexMap. With the default BTreeMap, Value is 32 bytes and there is no hash table to free. |
| serde_json | `unbounded_depth` | on | `deserialize_seq` at `0x1e37490` tests `byte [r14+0x48]` (`disable_recursion_limit`) before it decrements and increments `remaining_depth` at `[r14+0x49]`. That test is the `if !self.disable_recursion_limit` arm of `if_checking_recursion_limit!` (de.rs 1363-1370), and the field exists only under the feature. |
| serde_json | `arbitrary_precision` | off (inference) | `$serde_json::private::Number` (number.rs TOKEN, under the feature) does not occur. This is an absence, so it is recorded as an inference. |
| clap 2.34.0 | `suggestions` | off | Neither `Did you mean` (suggestions.rs, `did_you_mean_flag_suffix`) nor the `invalid_subcommand` message (errors.rs, only reached when `did_you_mean` returns Some) occurs. Messages from the same errors.rs occur 13 times (`Found argument '`, `For more information try `). Without the feature, `did_you_mean` always returns None and both formats are dead code. |
| clap 2.34.0 | `color` | off | ansi_term's `RESET` (`ESC[0m`, ansi.rs 78), which every painted span writes, does not occur. clap only paints with ansi_term under `cfg(all(feature = "color", not(windows)))` (fmt.rs). |

So clap 2.34.0 is built without its default features `suggestions` and `color`. `vec_map` and `wrap_help` are not decided here.

## Consequence for harnesses

Cargo unifies features, so the node has a single serde_json with `raw_value`, `preserve_order` and `unbounded_depth`. 459 harness
Cargo.toml files in research/work-items enable `raw_value` and `unbounded_depth` without `preserve_order`. That is harmless only
for functions that never touch `serde_json::Map` or `Value`. A harness that instantiates either needs `preserve_order`, as
RE-008-node115-artifact-map-readers does. Its compiled matches at `0x4e28680` and related addresses agree with the witness above.

## Observation, inference, unknown

- Observation: the string counts and instruction runs in `offline.log`, all read from the ELF.
- Inference: mapping those bytes to features uses the cfg gates quoted from the crates.io sources of serde_json 1.0.151,
  clap 2.34.0 and ansi_term 0.12.1, as shown in `offline.log`. `arbitrary_precision` off rests only on a missing string.
- Unknown: the features of the other directories in table.json. This packet does not edit table.json, which belongs
  to the #11387 packet.

## Files

- `probe.py`: the checks. `--check` compares the result with `features.tsv`.
- `features.tsv`: crate, feature, state, witness.
- `offline.log`: commands and outputs (probe, disassembly of the four instruction runs, quoted source gates).
