# RE-001 #3925 · Who owns createVault, vault distribution, the vault address and the holding value?

- Component `vaults` (part of #3925). Owner evidence only: no registry row, owner or gate is changed, nothing is matched here.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses. The file is read as data and never run.
- Question: the [vaults list](../RE-001-node115-vaults-binary-inventory/README.md) counts five functions without proof of an owner and leaves three
  without a window undecided. What do the [ownership rules](../RE-001-node115-ownership-rules/rules.md) say if the receiver (R4) and the source line (R5a) are read from the binary?

## Result

| Functions | Bytes | On main | Evidence says | |
| --- | ---: | --- | --- | --- |
| createVault `0x2bdd3b0` `0x54a45a0` `0x54a4cb0` | 5,382 | vaults, weak | **exchange**, R4, probable | not vaults |
| vault distribution `0x2bddac0` `0x54a53c0` `0x54a6000` | 8,649 | no window, undecided | **exchange**, R4, probable | not vaults |
| address of a new vault `0x46dba10` | 399 | vaults, weak | undecided, lead action-wire | nothing speaks for vaults but its registration |
| holding value `0x3694920` | 649 | vaults, weak | undecided, lead l1-shared | nothing speaks for vaults but its registration and its one caller, and callers are no evidence (R6) |

[decisions.tsv](decisions.tsv) has one line per function. No function of the eight has evidence for vaults that the rules accept.

## createVault

The missing Location is one call deeper. Each handler builds a record in its own frame and passes it with its state to an account wrapper; the wrapper passes both to a third function.

| Handler | Wrapper | Closure body | Its own line |
| --- | --- | --- | --- |
| `0x2bdd3b0` | `0x2c3c800` | `0x2c3d6a0` | `l1/src/exchange/impl_vault.rs:154:63` |
| `0x54a45a0` | `0x5591200` | `0x559ac10` | the same |
| `0x54a4cb0` | `0x558f9e0` | `0x559e900` | the same |

Every word that the third function reads from the record is written by the handler, and the word at +0x68 is the handler's creator argument, which the third function follows to a 20-byte key.
So the record is the capture of a closure of the handler, and the third function is its body. Wrapper and body have one user each in #115 (calls, jumps and relocated pointers were searched).
Rust compiles a closure from the file of the function that contains it. The state is the same pointer in all three. `0x2c3c800` also holds `l1/src/exchange/impl_abstraction.rs:279`.

## Distribution

The first argument after the result is the same state: the three functions use it at 15, 20 and 20 offsets, and the closure body of the same copy uses every one of them. The two layouts do not mix (control).
[RE-001-i3925-vaults-router-receivers](../RE-001-i3925-vaults-router-receivers/README.md) read them as vault leads because the operation is on the selected Vault, as in the
tag-52 lookups `0x2bef4a0` `0x54cb650` `0x54cb960` that a published ruling gives to vaults. The cases differ: a tag-52 lookup uses nothing of the state once
`Vault::modify` has returned; a distribution handler goes on to use 9, 14 and 14 offsets of it after `Vault::distribute`, for the clock, the DEX list, the volume maps and the event record.
This packet does not touch the tag-52 ruling. Their first argument is the same state too, so whoever rules on these six should say whether that ruling stands.

## The two that stay open

- `0x46dba10` takes a user and the whole `CreateVaultAction`, copies the request without its fee and hashes both. It gets no state and no vault. The type belongs to action-wire. R1 names
  code that reads a whole field set, but here the reading is an inlined clone in a function with another purpose, so it is written down as a lead.
- `0x3694920` takes the token legs of a BOLE user, a token, two flags and the reserve map ([its receiver](../RE-001-i3925-vaults-bole-receiver/README.md)). `l1/src/bole/user_state.rs` is a file of
  l1-shared, but no line or text ties this body to it.

## What it means for the vaults list

If the six handlers go to exchange, the list has 269 functions, and two of them (1,048 bytes) still have no proof of an owner. The three distribution bodies then
have to be matched for exchange, not for vaults. That needs the single decision in rules.md ("createVault and the other vault handlers") to be replaced, and the exchange inventory to
take six functions, three of them without a window.

## Observed, inferred, open

- Observed: argument flow, offsets, calls, users and Locations, as printed in [offline.log](offline.log).
- Inferred: that the state is the type `Exchange` (published layout, and the files of its methods); that the third function is a closure body and not a function that takes a struct of references. In that case
  the line still shows a method of the same state in `exchange/impl_vault.rs`, and R4 gives the same answer.
- `probable`, not strong: the ABI does not show the declaration, and the rules grade lines of `impl_vault.rs` as probable.
- [flow.py](flow.py) follows values through registers and the frame, keeps only what all paths agree on, and does not see landing pads. It assumes that a callee leaves the caller's saved arguments alone.

## Reproduce

Python 3 with Capstone 5.0.7, a few seconds.

```sh
P=research/work-items/RE-001-i3925-vaults-handler-owners
python3 -B $P/verify.py | cmp - $P/offline.log
(cd $P && sha256sum -c MANIFEST.sha256)
python3 tools/run_tests.py --only tests/test_vaults_handler_owners_115.py
```

The log ends with four controls that must be refused: another value as the state, the record moved by 8 bytes, the wrapper of another copy, and the offsets of the other state layout.
