# RE-005 · #3912 · Nested enums and the five complete JSON dispatchers

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Can we distinguish the tagged enum writers from the untagged copies
that defeated the [earlier symbol match](../RE-005-i3912-action-dispatch-calls/README.md)?
Do the disjoint JSON writers expose enough information to predict all
remaining direct calls in their dispatchers?

## Evidence

- Change types: non-ui
- Test results: [Linux x86-64 offline runs](validation.txt) on `31eff351d14811b84f299ad7dae280d8e33f2654` plus this packet and the retained-entry replay changes. Both inventories reproduced. 47 focused Python tests, 98 action-wire Rust tests, eight alternate serializer Rust tests and Clippy passed.
- Proof of change: [Full comparison](comparison.json), [125 new calls](operands.tsv) and [placed bytes](placed.hex). Raw equality rises from 111,139 to 111,578 of 112,264 bytes. Five complete FDEs match without masks, six only outside the remaining PLT32 operands, zero fail the latter comparison. The 48,568 bytes in the five FDEs were already counted as covered. No gate or denominator change.
- Runtime logs: [Replay, initial failures and controls](validation.txt). Only independent programs ran. No captured process, keys, transactions or network data were used. The checkout prefix is removed from paths.

| JSON dispatcher VA | New calls | Unmasked equality | Remaining masks |
| --- | ---: | ---: | ---: |
| `0x2bc95f0` | 15 | 9,713 / 9,713 | 0 |
| `0x2bd0ef0` | 18 | 9,713 / 9,713 | 0 |
| `0x36aef70` | 44 | 9,714 / 9,714 | 0 |
| `0x4d81e00` | 8 | 9,714 / 9,714 | 0 |
| `0x4d89700` | 10 | 9,714 / 9,714 | 0 |

## Derivation

[enum_calls.py](enum_calls.py) fills the eleven dispatcher FDEs with
00, then FF in another image. It reuses the unlinked Rust objects
and the disjoint child search of the preceding packet. Both predictions
must agree before any old links or original dispatcher bytes enter the
comparison. The five JSON bodies retain their original reuse labels.
All addresses are ELF virtual addresses. An operand offset denotes the
first byte after the E8 opcode relative to its dispatcher.

The previously matched enum writers in each family agree on one
serialize_struct_variant helper. Find outside callers by decoding from
FDE starts. Read the nested enum definitions in
[vote_global.rs](../../../src/node115-alt-trading-action-serialize/src/vote_global.rs),
[deploy.rs](../../../src/node115-alt-trading-action-serialize/src/deploy.rs) and
[user.rs](../../../src/node115-alt-trading-action-serialize/src/user.rs).
Preserve declared order, explicit serde names and camel case.
The report uses these modules as of `11a5cc8550`, kept in [inputs](inputs/)
because the crate has changed since. The
[payload-link test](../../../tests/test_action_wire_payload_links_115.py)
requires the live declarations to give the same schema.

| Action index | Enum | Table slots | Struct variants |
| ---: | --- | ---: | ---: |
| 20 | VoteGlobalAction | 114 | 25 |
| 21 | ValidatorL1VoteAction | 7 | 1 |
| 27 | SpotDeployAction | 16 | 15 |
| 68 | Hip3DeployAction | 18 | 10 |
| 79 | UserOutcomeAction | 4 | 4 |

Require exactly as many direct helper calls as struct variants. Find
one referenced table with that enum's slot count and signed i32 offsets
relative to the table start. Each target must be an instruction start
in the same FDE. Adjacent tables can have an extra word that happens
to resolve inside the first function. The source count sets the extent.
For each struct variant follow its entry through direct jumps to the
first call. Check the name loaded into R9 from read-only data, the length
passed on the stack and the exact tagged helper. In each family four
functions make a single call to the helper. Only one matches the
seven-entry switch and its E arm at index 6. This recovers the eleven
ValidatorL1VoteAction calls excluded by the first method.

These checks predict 55 addresses across 1,749 entries and 605
struct-variant setups. The other 70 calls belong to the JSON dispatchers.

- **63 named structs** pass the Rust type name in RDX and its byte length in ECX to the family's tagged struct helper as the first call. Require an exact symbol suffix and unique caller. Check agreement with any earlier independent placement.
- **One CSignerAction** selects its arms by comparisons. Check all three literal references, unjailSelf, jailSelf and voteJail, and the length and helper at the voteJail call.
- **Six unit calls** use two serializers, each shared by three arms. Look for the tag key, value and serializer loads at receiver offsets 32, 40, 48, 56 and 64, a single entry call between the JSON brace stores, and two further calls to the same other function. The entry helper is the first external callee of the family's tagged struct serializer. This shape and the growth interpretation are inferences.

The [tests](../../../tests/test_action_wire_enum_calls_115.py) invalidate
each table slot, vary every struct-variant length, key and helper, damage
the named-struct strings and unit braces, and shift each new call by
eight bytes. They reverse every placement and verify the previous digests.

## Replay and limits

Registration blocked four earlier checks, as shown in the log. The
original dispatcher and Wave 1 verifiers compared the latest links to
their earlier inputs. Both predecessor registry tests also expected
their own source digest. The checks now follow the named predecessor
chain to their retained entries. Original records, compiler archives
and negative results remain unchanged.

There are 196 unplaced four-byte call fields in six MessagePack
dispatchers. No claim is made for full child code, the semantics of
non-struct arms, uniqueness of the original Rust types, or whole-module
identity. Only the dispatcher instructions are credited.

## Reproduction

With the cached dependencies, NumPy and Capstone from the offline environment:

```sh
export CARGO_NET_OFFLINE=true PYTHONDONTWRITEBYTECODE=1
libs=$(uv run --offline --with pyelftools==0.33 python -B -c 'import elftools,pathlib; print(pathlib.Path(elftools.__file__).parents[1])')
export PYTHONPATH="$PWD/tools:$libs"
c=research/work-items/RE-005-i3912-action-enum-calls
a=research/work-items/RE-005-node115-action-serialize-dispatch
out="$PWD/work/aw16/next115/dispatch-link/serde"
make doctor
make reproduce
python3 -B research/work-items/RE-010-alt-action-serializers/rebuild.py
bash "$a/build.sh" "$out"
python3 -B "$a/verify.py" --build-dir "$out"
python3 -O -B research/work-items/RE-010-i3912-action-wire-relocations-wave1/rebuild.py --double-build --stage
python3 -B "$c/enum_calls.py"
python3 -B -m unittest -v tests/test_action_wire_enum_calls_115.py tests/test_action_wire_dispatch_calls_115.py tests/test_action_wire_dispatch_data_115.py tests/test_action_wire_action_serialize_dispatch_115.py tests/test_action_wire_i3912_relocations_wave1_115.py tests/test_action_wire_i3912_serializer_2bcbbf0_115.py tests/test_alt_action_serializers_115.py tests/test_action_wire_reuse_callee_audit_115.py tests/test_action_wire_multisig_rmp_link_115.py tests/test_action_wire_multisig_outer_writers_115.py
cargo +1.95.0 test --offline --locked --manifest-path src/action-wire/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/node115-alt-trading-action-serialize/Cargo.toml
cargo +1.95.0 clippy --offline --locked --manifest-path src/action-wire/Cargo.toml --all-targets -- -D warnings
(cd "$c" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```
