# RE-007 #3920 · Owner of 20 HIP-3 readers, element decoders of 17 row visitors

Component `dex-registry`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This corrects registry rows of earlier packets after an audit. It adds no
window and no matched byte.

## What changed

| Rows | Before | Now |
|---|---|---|
| 20 reader windows, 40,432 bytes | `foundation`, 7 of them tagged `vendored-crates` | `dex-registry`, first-party |
| 17 row-list visitors, 490 bytes each | label `L1Map ... Rows<usize, i64>` at every address | label names the element decoder each copy calls |

Observation: each of the 20 bodies holds every listed field name of one record,
either as compared immediates at the offsets of the name or as referenced
read-only bytes. None holds a listed name of another record.

| Record | Windows | Bytes | Names found |
|---|---:|---:|---:|
| `Hip3Limits` | 8 | 34,089 | 6 |
| `Hip3Schema` | 5 | 1,720 | 6 |
| `Hip3State` | 3 | 2,115 | 4 |
| `MainOrHip3::Hip3` | 3 | 1,539 | 4 |
| `MainOrHip3::Main` | 1 | 969 | 4 |

The body at `0x44643f0` is the one already credited to `dex-registry` at
`0x2bac580` and `0x5479010`.

Observation: the 17 visitors share one compiled body, built as
`Rows<usize, i64>`. The call at `+0x9f` reaches 17 different element decoders,
listed in [attribution.json](attribution.json). 16 are matched in other
packets. `0x19b9640`, called by `0x27f4580`, is not compared. The visitors stay
counted under the project decision on copies with different callees.

## Rule for generic readers (audit item dex9-3)

A serde generic such as `rmp_serde::Deserializer::any_inner` becomes
first-party code here when the derived visitor of a registry record is inlined
into it. Such a body counts as `dex-registry`, with no dependency tag, when it
holds every listed field name of that record. `verify.py` checks this for the
10 `any_inner` rows of `Hip3State`, `MainOrHip3` and `Hip3Schema` that are
already registered that way. The records with two-letter field names
(`Hip3StarState`, `Hip3DeployerFee`, `Hip3DeployerFeeState`) cannot be
decided by names: two letters also occur in other bodies. Their rows keep
their owner, and the decision for them stays open.

## Limits

- The type names come from the harness packets. Equal code does not prove a
  type argument, so `element_symbol` is the name used there.
- Two `Hip3Limits` readers (`0x1f17dc0`, `0x4060ee0`) read JSON; the others
  read MessagePack. The five `Hip3Schema` bodies are field visitors.
- A name whose last byte is compared alone after a register load is not
  counted, so `Hip3Schema` is checked with `name` instead of `full_name`.
- Several names are compared byte by byte. The search sees which letters occur
  at which offset, not which length branch they belong to.
- Seven readers of the same records hold no field name (`nameless` in the JSON)
  and keep their present owner. So do the `Hip3DeployAction` and `StarAction`
  visitors, whose bodies were not checked here.
- No gate change.

## Evidence

- Change types: non-ui
- Test results: [offline log](offline.log).
- Proof of change: `verify.py` derives names and call targets from #115 and
  compares the registry rows with them. Misspelled and altered names are rejected.
- Runtime logs: static analysis only, no node execution.

```sh
python3 -B research/work-items/RE-007-node115-dex-registry-decode9-attribution/verify.py
```
