# RE-011: register the compiled rescue bodies over copy and unmatched entries

- Component: `evm` (issue 3918). The windows themselves are library instances: foundation with the `vendored-crates`
  or `rust-alloc` dependency tag, not first-party evm credit.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  The binary is only read.

## Question

The sector 4 rescue (`e0453c92b9`) landed 15 evm packets but registered only the windows that did not overlap existing
entries. Which of the left-out records already sit in the registry as automatic copies or unmatched candidates, and do
the committed compiled bodies hold up for them?

## Result

[register.py](register.py) checks each body against the node (target digest, source digest, no difference outside the
recorded relocation fields) and then rewrites the registry. Output: [offline.log](offline.log).

| Change | Windows | Bytes |
| --- | ---: | ---: |
| Differing-callee copies (`node115-dcopy-*`) replaced by the compiled `serialize_field` bodies from `RE-011-i3918-evm-tx-fields-2339dc0` and `RE-011-i3918-evm-header-fields-233a5b0` | 8 | 732 |
| Unmatched same-extent candidates now matched: `0x1768f50` (alloc prefix drop guard, `rust-alloc`) and `0x176ba60` (`Signed<TxLegacy>` drop glue, `vendored-crates`) | 2 | 262 |
| Rescue windows `0x233a0e0` and `0x233b8a0` moved from evm to foundation / `vendored-crates` | 2 | 199 |

- The 8 replaced extents were already registered: they add no bytes. At registration time two of the copies were filed under abci and two under
  evm, neither of which owns them; all 8 are now foundation / `vendored-crates`, with the old entry kept in `prior_candidate`.
- The 2 candidates were registered without a match; they are newly matched (262 bytes). Their owner tags are unchanged.
- The field writers test the struct-as-map flag at +11, write a fixed key and tail-call the value writer: an
  `rmp_serde` `Compound::serialize_field` instance. That is library code, so the two rescue windows registered as
  first-party evm move as well (`RE-001-node115-function-owners/moved-windows.tsv`).

[tests/test_evm_rescue_packets_replay_115.py](../../../tests/test_evm_rescue_packets_replay_115.py) replays all 34
records of the 15 rescue packets without cargo: each committed body differs from the node only inside its relocation
fields, and each record is registered once and cites its packet (`0x1768680` is a control in its packet and stays an
exact copy). Controls: a flipped byte outside the fields and a dropped relocation are caught.

## Limits

- The relocation fields were taken as recorded by the rescue packets; the method is theirs (unlinked object bodies).
- The labels name the key each writer emits; the node types behind the values are not established here.
- No gate change.

## Reproduce

```sh
python3 research/work-items/RE-011-node115-evm-rescue-replacements/register.py
python3 -m unittest tests.test_evm_rescue_packets_replay_115 -v
```
