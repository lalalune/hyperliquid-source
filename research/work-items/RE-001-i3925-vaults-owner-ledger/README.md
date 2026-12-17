# RE-001 #3925 · Which node #115 functions belong to vaults

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses, static only. MIT.

## Question and result

`total_function_windows` needs a reviewed list of the functions vaults owns.
[ledger.tsv](ledger.tsv) gives one decision for each of 426 candidate
functions. No row is `open` any more. The ledger is still **partial** as a
denominator: rows marked `?` are leads, and functions no rule below reaches
are missing, so the registry field stays null and no gate changes.

Owners follow the conventions of
[RE-001-node115-function-owners](../RE-001-node115-function-owners/README.md):
derived code belongs to the owner of the type, also inside a library decoder
that inlines the type's visitor; library generics that name no first-party type
stay with the library; drop glue is `sysroot:core`; `*Action` types belong
to action-wire.

| Class | Meaning | Owner | Compared | Uncompared |
| --- | --- | --- | ---: | ---: |
| body | function of `l1/vault/*` or `l1/sub_account.rs` | vaults | 11 (9,699 B) | 8 (22,794 B) |
| derive | serde or Debug output of a vault or subaccount type | vaults | 83 (41,779 B) | 23 (27,824 B) |
| decoder | library decoder with a vault type's derive code inlined | vaults | 62 (154,173 B) | 10 (76,973 B) |
| derive-unplaced | derive output of a record whose source module is unknown | not counted | 10 (3,764 B) | 0 |
| action-type | derive output of an action type | action-wire; VoteGlobalVaultModification unsettled | 86 (35,962 B) | 11 (68,300 B) |
| drop | drop glue | sysroot:core | 6 (2,198 B) | 6 (3,463 B) |
| generic | library generic that names no vault type | dependency | 10 (20,685 B) | 23 (37,082 B) |
| other | another component's function | see row | 8 (3,396 B) | 69 (98,315 B) |
| open | owner not established | | 0 | 0 |

Body, derive and decoder together are **197 functions and 333,242 bytes**, of
which 156 functions and 205,651 bytes are compared. This is a lower bound for
vaults. The `registered` column shows where each row is registered: 24 of the
197 sit under foundation (16) or foundation with the vendored-crates tag (8),
41 are not registered.

## Candidates

The candidates are the union of

- every window registered under vaults without a dependency tag;
- the 20 functions of [RE-007 closure](../RE-007-node115-vaults-closure/README.md)
  and the rows of the [mapped inventory](../RE-001-node115-vaults-mapped-inventory/README.md)
  (one of them, 0x46c9450, is already registered to action-wire and is left out);
- the 70 uncompared functions allocated to this component by address;
- the unregistered functions called by a registered vaults window or a core function;
- unregistered functions that load the vtable of a vault `Visitor::expecting`;
- every function the function-owners table gives to vaults that holds a derive
  string, except copies of the two-key serializer 0x4d7f170 that the
  [copy packet](../RE-001-node115-exact-copy-registration/README.md) places in
  orderbook or staking.

Callers of vaults functions are included only where they were decided. A
function that no rule above reaches is missing.

## Decisions

`body` needs a panic Location in an owned path, or a direct call edge to or
from such a function. 0x44ad030 (`Vault::modify`) has neither a Location nor
a direct vaults caller; it rests on its address between two vault bodies and on
the [interpreted vectors](../RE-001-node115-vaults-behavior-vectors/README.md).

`decoder` and the action-type decoders cite their derive string
(`derive:struct Vault with 13 elements`). serde passes it as `&&str`, so the
verifier follows the relocated pointer. `loads:X` means the function loads a relocated slot whose target is X,
for a call through a register.

Findings that change earlier assumptions:

- Six handlers of 4,622 to 8,985 bytes (0x2c3d6a0, 0x559ac10, 0x559e900,
  0x2c3f5e0, 0x5594f60, 0x55988f0) carry `l1/src/exchange/impl_vault.rs`
  Locations. They belong to exchange, not to vaults.
- 70 functions were allocated to vaults by address. Seven are bodies and 21
  are derive output. Four are drop glue, one is a library generic, 34 belong
  to other components (most of them leads, marked `?`) and three are open.
- 0x47d4cd0 holds `struct UserState with 4 elements` and is not vaults.

An owner with a question mark is a lead taken from callers or keys. It has
not been established. `registry:` rows repeat an existing registration and
were classified from its label; this packet did not check them again. The
`compared` and `registered` columns are a snapshot of the registry when the
ledger was written.

## Settled after review (2026-12-17)

Three functions that were registered under vaults are called mostly from
outside `l1/vault`. They now sit under the owner the callers point to; the
moves are rows of
[moved-windows.tsv](../RE-001-node115-function-owners/moved-windows.tsv), so
packets built before them replay through `moved.restore()`.

- 0x14ca350 (148 B), a finite f64 ratio clamp, is reached through GOT slot
  0x64e0058 from the oracle price average 0x447fe90 and the vault deposit
  0x44ae810 only. It names no first-party type. Moved to foundation, which is
  also what [RE-001-node115-finite-ratio-clamp](../RE-001-node115-finite-ratio-clamp/README.md)
  says.
- 0x369a210 (434 B) looks up a per-user value by 20-byte address and falls
  back to a LazyLock default. `callers.py` finds 30 call sites in 26 functions:
  exchange, orderbook, evm, dex-registry, l1 reply code and one in
  `vault_amount` 0x44a9430. [spot_read.py](spot_read.py) shows that the spot balance
  precompile 0x38e5d00 reads a B-tree with u64 keys and 0x20-byte values out
  of the returned value. Moved to risk (`l1/spot_clearinghouse`). That owner
  is an inference from this read and the callers, so the ledger writes
  `risk?`. It is certainly not vaults.
- 0x3714110 (49 B) builds the default value of that map; it is reached
  through .data slot 0x64fb8b0 from 0x369a210 and ten other functions. Same
  owner as 0x369a210.

- 0x4e0c590 (558 B), 0x4e0e2d0 (190 B) and 0x4e0eeb0 (190 B) have one
  caller, 0x4d8ead0. [enum_arms.py](enum_arms.py) reads the 15 variant labels
  that 0x4d8ead0 writes as inline msgpack strings (order, default,
  governanceProposal, twapOrder, setGlobal, spot, createVault, liquidation,
  createSubAccount, cancel, twapCancel, delayed, trailingStop, validatorVote,
  token) and the function each label calls: delayed 0x4e0c590, setGlobal
  0x4e0e2d0, liquidation 0x4e0eeb0. Its caller 0x5922bd0 writes the
  `status` (`ok`/`err`) and `response` keys. These are the 15 labels of
  `FActionSuccess`, whose JSON writer 0x4d8e0a0
  [RE-010-node115-order-cancel-replies](../RE-010-node115-order-cancel-replies/README.md)
  places in action-dispatch, so 0x4d8ead0 is the msgpack writer of the same
  enum and the three data writers go to action-dispatch. createVault and
  createSubAccount are only two of the 15 labels. None of the three is
  registered.

## Replay

```sh
p=research/work-items/RE-001-i3925-vaults-owner-ledger
python3 -B "$p/verify.py"
make fde-index
python3 -B "$p/callers.py" 369a210 3714110 14ca350 46dba10 593e680
python3 -B "$p/spot_read.py"
python3 -B "$p/enum_arms.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`verify.py` compares all extents with .eh_frame and re-derives each cited
call edge, Location, vtable load, key and derive string by decoding the named
function. It rejects every extent moved by one byte and every altered fact.
`callers.py` scans all rel32 fields of .text and confirms each hit by decoding.
It does not see computed calls. Raw output is in [offline.log](offline.log).

## Next step

Propose the 24 foundation registrations of vault decoders and derive output
to their reviewers, then turn the `?` leads into decisions and set a
denominator.
