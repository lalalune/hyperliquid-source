# RE-001 node #115: derived `Clone` of the governance vote actions

Issue #3906. Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** 20 functions of one probe library equal 85 complete `.eh_frame` FDEs (87,242 bytes) with no registered
window at discovery. Every byte outside a relocation field, every exception table and every switch table entry is equal.
The bodies are relocation-qualified: the 1,799 operand fields are resolved, not placed.

| Function | Example | Copies | Bytes each |
| --- | --- | ---: | ---: |
| `VoteGlobalAction::clone`, 114-entry switch | `0x2936420` | 5 | 4,647 |
| `SetBole::clone` | `0x2cd4910` | 6 | 2,175 |
| `TokenChange::clone` | `0x2939de0` | 8 | 1,191 |
| `CValidatorAction::clone` | `0x2936180` | 8 | 671 |
| `ValidatorL1VoteAction::clone` | `0x293a800` | 8 | 530 |
| `VaultChange::clone` | `0x29353f0` | 8 | 328 |
| `RawMarginTable::clone` | `0x3d29ce0` | 5 | 311 |
| `SetUsdcEvmContract::clone` | `0x2937970` | 7 | 258 |
| `Template::clone` | `0x2938770` | 7 | 1,070 |
| `OutcomeSettlement::clone` | `0x2456bd0` | 3 | 849 |

These and two smaller ones are 58 first-party windows and 62,022 bytes. The other 17 windows (15,183 bytes) are
`alloc` and `core` code for the same types: tree and vector clones, two iterator closures and two destructors.

## Types that only `clone` shows

The types are the ones of the [ordering packet](../RE-001-node115-alt-vote-ordering/README.md), changed as follows. Its
windows and those of the [maps packet](../RE-001-node115-alt-vote-maps/README.md) are still equal after the change.

- **Wrapped integers.** When every field of a variant is a plain value, rustc turns its derived `clone` into one copy of
  the whole 240-byte action. The node does that for the `bool` variants, but not for the variants `B_`, `E_`, `M_`,
  `Q_`, `G`, `Q`, `X`, `Cc_` (64-bit), `O_`, `Bb_`, `Ooo_` (non-zero 64-bit) and `Jj_` (8-bit). These hold a wrapped integer, not a plain one.
- **Foreign address types.** The node also copies `Aa_` (node IP and `bool`) and `Hh_` (address and `bool`) whole.
  The probe does so only with `NodeIp` and `Address` outside the crate of the actions. Inside it, rustc does not inline
  their `clone` into this large function and the variants are copied field by field (4,705 bytes instead of 4,647).
  A bare standard-library type in these two fields could look the same.

## Name and description

`name_and_description` and the two question pairs were first written as `(Text, Text)`. In `0x2938770` the node
clones the second string before it stores the first one (the stores at `0x2938977` follow the second `memcpy`); a
tuple clone stores the first string at once. A struct `NameAndDescription { name, description }` with derived
`Clone` gives the node order, and then `Template::clone` (7 copies) and `OutcomeSettlement::clone` (3 copies) are
equal: 10 more windows, 10,037 bytes, registered for `action-wire`. The ordering and maps packets keep the same
windows and bytes with the struct; three relocation symbols of the maps packet now name
`drop_in_place<NameAndDescription>`. The binary does not show whether the node type is this struct or another type
with the same `clone`. The seven `Template::clone` copies are one compiled body; the operands of each copy are
resolved against its own callees.

## Checks

The comparison is the one of the ordering packet, with every distinct body of a symbol as a candidate. 53 calls go from
one window of this packet to another, and each reaches the function that the source names.

## Unknowns

- `OutcomeDeployOperation::clone` (`0x2938c20`, 3,984 bytes) is not equal; the probe has 4,006 bytes. The node inlines the clone of the
  22-byte `SetSubDeployers` rows and copies each row in two parts. An `Option` or a nested pair among the small fields
  would give that row copy in isolation, but did not make the function equal. The row type stays open.
- The wrapper is called `Unvalidated` as in the serializer. Any local wrapper whose `clone` is not inlined fits.

This packet closes no gate.

## Reproduction

```sh
python3 -B research/work-items/RE-001-node115-alt-vote-clones/rebuild.py --build /tmp/vote-clones
python3 -B research/work-items/RE-001-node115-alt-vote-clones/rebuild.py
python3 -B -m unittest tests.test_node115_alt_vote_clones
```

The build is offline from vendored crates. The first command compiles the library with Rust 1.95.0 and fails if a stored
body changes. Nothing is executed.
