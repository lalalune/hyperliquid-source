# RE-002 #3929 · Serde decoders of deployments, templates and limits in node #115

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation is the research allocation; credit is `vendored-crates`. This
continues `RE-002-node115-deps-wave-requests` for the functions of
[scope.tsv](scope.tsv), one part of the open vendored-crate list. Question:
which field types explain the content decoders that the earlier packets left
open?

## Evidence

The probe is the one of `RE-002-node115-deps-wave-requests` (crate
`deps_requests`) with corrected payload types. Each correction was read from a
difference between the compiled and the target function and is confirmed by a
complete match:

- `RegisterHyperliquidity::nSeededLevels`, `RegisterToken2::fullName` are optional
  with a default: a sequence may end before them, where a plain `Option` would
  report an invalid length.
- `GossipPriorityGasAuctionChange` is an enum of its own with one variant next to
  `EnableAndRestart`. The error tag is 3, not 4.
- The keyword maps of templates sit in three newtypes, and a template id is a
  string in two.
- `RawMarginTier::maxLeverage` and vote `jj` share one `Unvalidated` non-zero byte.
  Votes `o`, `bb` and `ooo` read an `Unvalidated` non-zero 64-bit integer.
- In `SetBole::RateLimit` the three `…m` fields read an `Unvalidated` non-zero
  integer, the other four a plain one.
- The enum read at 0x1fe6bc0 holds the field `childAddresses` in its third variant
  and nothing in the first two.
- `RegisterSpot::tokens` is one newtype over a two-element array of `Unvalidated`
  tokens; the array has a sequence reader of its own.
- `unjailed` of `CValidatorAction::Register` and `::ChangeProfile` defaults to
  false, and `SetPerpAnnotation::displayName` and `::keywords` have defaults.
- `VoteGlobalAction::SetReferenceOracleConfig` (wire name `TT`) has a default for its
  last map `s`: a sequence may end after `d` and `o`.
- `UserGenesis` reads a one-level token newtype in `Unvalidated`, pairs of user and
  string, of token and string, and of user and flag.
- A bridge validator set holds a `BTreeSet` of profiles that are read as text and
  converted by a fallible `TryFrom<String>` in another crate, called through the
  GOT (0x3b2c7e0). The conversion error is moved with 16-byte stores, so the
  error type has 16-byte alignment (the probe gives it a `u128` variant). Its
  three sequence readers (0x1fe9080, 0x1feaa10, 0x5694860) match at 2 units only.
- The address of `ValidatorL1StatusAction::v` is read with no newtype layer and moved
  through one temporary: an option of a transparent wrapper over the 20 bytes. Its
  readers 0x200b3a0, 0x398aa00 and 0x56a5140 match at 8 units.
- The probe is built at 16, 8 and 2 codegen units. Both `UserGenesis` decoders and
  one `SetPerpAnnotation` decoder match only at 8 units; at 16 their code differs,
  for `UserGenesis` in the unwind cleanup of its vectors.

Every function refers to a `{pointer, length}` pair that describes the expected
type. [census.py](census.py) resolves it through `.rela.dyn` and stores the text
as `target_names`. Copies of one compiled body must refer to the same name.

| Target name | Bytes | FDEs |
|---|---:|---:|
| `struct RegisterTemplateArgs with 4 elements` | 8,409 | 3 |
| `struct variant CValidatorAction::ChangeProfile with 7 elements` | 7,412 | 3 |
| `struct variant CValidatorAction::Register with 3 elements` | 5,975 | 3 |
| `struct variant VoteGlobalAction::SetReferenceOracleConfig with 3 elements` | 5,965 | 3 |
| `struct UnvalidatedTemplateInstance with 3 elements` | 5,879 | 3 |
| `struct RegisterTemplateArgs with 4 elements` | 7,884 | 2 |
| `struct variant SpotDeployAction::RegisterHyperliquidity with 5 elements` | 7,578 | 2 |
| `struct variant Hip3DeployAction::SetPerpAnnotation with 5 elements` | 6,767 | 2 |
| `struct variant VoteGlobalAction::SetReferenceOracleConfig with 3 elements` | 5,951 | 2 |
| `struct UnvalidatedNamedOutcomeTemplateInstance with 2 elements` | 3,924 | 3 |
| `struct variant CValidatorAction::ChangeProfile with 7 elements` | 5,606 | 2 |
| `struct variant SpotDeployAction::RegisterToken2 with 3 elements` | 5,605 | 2 |
| `struct variant GossipPriorityGasAuctionChange::EnableAndRestart with 2 elements` | 3,689 | 3 |
| `struct UnvalidatedTemplateInstance with 3 elements` | 5,218 | 2 |
| `struct variant CValidatorAction::Register with 3 elements` | 5,080 | 2 |
| `struct RawMarginTier with 2 elements` | 3,306 | 3 |
| `struct variant SetBole::RateLimit with 7 elements` | 4,149 | 2 |
| `struct UnvalidatedNamedOutcomeTemplateInstance with 2 elements` | 3,904 | 2 |
| `struct variant Hip3DeployAction::SetPerpAnnotation with 5 elements` | 7,620 | 1 |
| `struct variant SpotDeployAction::UserGenesis with 4 elements` | 6,484 | 1 |
| `struct variant SpotDeployAction::UserGenesis with 4 elements` | 6,457 | 1 |
| `struct variant GossipPriorityGasAuctionChange::EnableAndRestart with 2 elements` | 3,091 | 2 |
| `struct variant SpotDeployAction::RegisterSpot with 1 element` | 2,942 | 2 |
| `struct variant SpotDeployAction::RegisterHyperliquidity with 5 elements` | 5,786 | 1 |
| `struct RawMarginTier with 2 elements` | 2,616 | 2 |
| `struct variant SpotDeployAction::RegisterToken2 with 3 elements` | 4,402 | 1 |
| `struct variant SpotDeployAction::RegisterSpot with 1 element` | 2,464 | 1 |
| none | 2,899 | 2 |
| none | 1,045 | 2 |
| none | 653 | 3 |
| none | 884 | 1 |
| none | 276 | 3 |
| none | 267 | 2 |
| none | 160 | 2 |

The 71 complete FDEs (312,085 bytes, 290,859 raw-equal) come from 34 compiled shapes. All differences lie in four-byte relocation fields. Apart from the type
names above, no destination is claimed: calls, panic locations and field-name
literals stay masked.

Inferences: the probe types are stand-ins, and names that the target does not
print are invented. A match fixes field order, defaults and newtype depth as far
as the code depends on them. Types of the probe that match nothing here only
shape shared helpers and earn nothing. Crates keep their own licenses (serde,
rmp-serde and serde_json are MIT or Apache-2.0); the probe is MIT.

## Replay

Linux x86-64, Python 3.12.3, rustc and cargo 1.95.0. No captured code runs.

```sh
export PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-002-node115-deps-wave-deployments
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py"
python3 -m unittest tests/test_deps_wave_deployments_115.py -v
bash "$p/build.sh" work/a && bash "$p/build.sh" work/b
python3 "$p/census.py" --write work/a work/b
```

The last command requires both clean build sets to select identical records.
Results are in [offline.log](offline.log).

Open: relocation destinations and the functions of scope.tsv without a record.
No component gate changes.
