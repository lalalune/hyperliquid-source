# RE-009 node #115: value of an account in one class of holdings (0x5575680 and 0x5575f60)

- Component: abci. Issue: #3923. Each function has one caller, a parallel iterator helper (`0x5b36e50`, `0x5b36980`).
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Virtual addresses, exclusive ends.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for all names and types.
- Static comparison only. Neither the node nor the harness is run. No gate is requested.

**Result.** Both functions equal what rustc 1.95.0 emits for the Rust in this packet with 4 codegen units: equal length, no differing byte outside the
relocation fields, equal unwind program and exception table. Every field is bound to an address; the stored bodies keep their empty fields.

| Function | Middle part of the exchange | Bytes | Raw equal | Fields | Exception table |
| --- | --- | ---: | ---: | ---: | ---: |
| `0x5575680`..`0x5575f5d` | empty | 2,269 | 2,042 | 68 | 68 |
| `0x5575f60`..`0x557683d` | `0xb70` bytes | 2,269 | 2,045 | 68 | 68 |

The two functions read the same fields. From the clearinghouses on, the second one finds each field `0xb70` bytes later. The harness builds the same source
twice, once for each layout (feature `later`). **Limit:** with both layouts in one crate the fold over the vault values is shared and stays a call, so the
packet does not show how the node holds the two copies. Whether the longer middle part is a type parameter there, and what it holds, is unknown.

## What the function does

The class is a byte with five values:

| Class | Value |
| ---: | --- |
| 0 | Sum over all clearinghouses of the account value, times the quote ratio of each (`+0x4e0`). An account without a row takes the lazily built default state. |
| 1 | Total of the spot balances, as a signed amount |
| 2 | Free balance of the staked token at its price; 0 without such a token |
| 3 | Account value of the shared account row |
| 4 | Sum over all vaults of the equity of the user, each turned into the quote of the first clearinghouse |

Class 2 divides by 100 for token 0. For other tokens a missing price gives 0. The result is held to 10,000,000,000,000,000 unless the token is number 1 or is
named `HYPE`. The product with a quote ratio becomes 0 if it is not finite and is held to a hundredth of the signed range.

## What the code shows about the source (inference)

- The equities of the vaults are collected into a vector first and summed after that. The view that each call copies is made before the vector.
- Classes 1 and 4 and class 2 turn an amount into a signed one through different functions: the location of the failing conversion and its text differ. The
  harness has `From<Ntl> for Signed` and `Ntl::signed`. Which of the two forms the node uses where is not known.
- The name `HYPE` is read from memory and not compiled into the comparison, so it comes from another codegen unit. The harness has a static of the base
  crate for it.
- The iterator of the vault map is built inline in both storage forms.
- The error made for a missing first clearinghouse is 112 bytes with alignment 16. The lazily built default state is `0x78` bytes.

## Operands

Library locations, texts and format strings are compared by content. For first-party locations the record keeps both sides, because the harness has its own
lines. Callees marked "different body" are stand-ins with only the signature modeled, and are tied to the node by their place in this function. "Not
compiled" callees are declared only. The addresses in `cases.json` were read from #115; they are not predicted by the harness.

<!-- referents -->
| Compiled symbol | #115 address | Compiled body |
| --- | --- | --- |
| `_RNvMs0_NtNtNtNtCsjrHSEGnQ3l9_3std3sys4sync4once5futexNtB5_4Once4call` | `0x5c87d50` | equal body |
| `_RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed` | `0x1680c10` | equal body |
| `_RNvNtCsgEmfK2I1SDS_4core6result13unwrap_failed` | `0x1680c30` | equal body |
| `_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup` | `0x1680cab` | equal body |
| `_RNvNtNtCsgEmfK2I1SDS_4core9panicking11panic_const24panic_const_neg_overflow` | `0x1681de0` | equal body |
| `_Unwind_Resume` | `0x63f0a50` | static or table |
| `_ZN111_<alloc::vec::Vec<T> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<T, I>>9from_iter` | `0x5b89cf0` | different body: 1201 bytes built, 974 in the node |
| `_ZN4core3ptr50drop_in_place<val_l1::clearinghouses::Error>` | `0x44e0810` | different body: 408 bytes built, 842 in the node |
| `_ZN6val_l114clearinghouses7DEFAULT` | `0x64fda80` | static or table |
| `_ZN8val_base14overflow_event` | `0x4524e40` | different body: 15 bytes built, 369 in the node |
| `_ZN8val_base21IndexMap<K, V>3get` | `0x4716be0` | different body: 597 bytes built, 214 in the node |
| `_rjem_sdallocx` | `0x635de30` | not compiled by this harness |
| `account` | `0x369a210` | not compiled by this harness |
| `account_value` | `0x36931e0` | not compiled by this harness |
| `free_balance` | `0x3c3bf50` | not compiled by this harness |
| `price` | `0x3bf61d0` | not compiled by this harness |
| `quote` | `0x434f790` | not compiled by this harness |
| `spot_total` | `0x3bf4cb0` | not compiled by this harness |
| `totals` | `0x3beb980` | not compiled by this harness |

## Reproduce

```sh
python3 -B research/work-items/RE-009-node115-class-value/verify.py --rebuild --controls
```

`verify.py` alone replays the stored body. [offline.log](offline.log) is the output of the command above. The verifier is that of
[RE-007-node115-child-netting-entry](../RE-007-node115-child-netting-entry/README.md), unchanged.
