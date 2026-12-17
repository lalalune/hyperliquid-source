# RE-007-node115-serde-field-visitors-3: 12 more serde field visitors, 3,820 bytes

- Components: abci, orderbook, action-wire. Issue: #3916.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  Addresses are ELF virtual addresses.
- Claim status: observation for bytes, keys and bindings; inference for source form. No gate change.

## Result

12 field visitors that had no window match a clean Rust build (rustc 1.95.0, opt-level 3, overflow checks, one codegen unit):
no byte differs outside the relocation fields, and 3,732 of 3,820 bytes are raw-equal. No operand was placed.

| Component | Type | Functions | Bytes |
| --- | --- | ---: | ---: |
| abci | `HashHardQuorum` | 6 | 2,163 |
| orderbook | `Trigger` | 3 | 672 |
| action-wire | `SpotDeployAction::UserGenesis` | 1 | 453 |
| action-wire | `SpotDeployAction::RegisterHyperliquidity` | 1 | 359 |
| action-wire | `UserOutcomeAction::NegateOutcome` | 1 | 173 |

Owners are the reviewed type owners of the RE-001 ownership table (`SpotDeployAction` and `UserOutcomeAction`: action-wire).
These were leads of [RE-007-node115-serde-field-visitors-2](../RE-007-node115-serde-field-visitors-2/leads.log); the source forms
are the ones described there: private visitors behind a `u32` or `usize` length, one arm per alias, and arms ordered by key length.

## Evidence

`verify.py` binds all 22 relocations (10 jump tables entry by entry, 12 constants by content), checks one call site per function
and rejects 58 corrupted inputs. The type name is checked for all 12:

- For the three JSON visitors the caller loads `struct variant <Enum>::<Variant> with N elements`.
- For `HashHardQuorum` and `Trigger` the caller is the map-key reader `next_key`, which loads no type name. The check then follows
  the one call into that reader from the struct decoder, and the decoder loads `struct <Type> with 3 elements`.

In every case N equals the number of field indices of the visitor. [offline.log](offline.log) is the output of `verify.py`.

```sh
python3 research/work-items/RE-007-node115-serde-field-visitors-3/verify.py --rebuild
```
