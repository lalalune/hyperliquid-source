# RE-010 #3920: What does #115 return for raw 11 (`setSubDeployers`), from the deploy dispatcher entry to its return?

- Component ID: `dex-registry` (issue #3920).
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: base `65a2ed4a924616b560aeffc6e43b7a31cff9781e`. No reference
  source was used.
- Claim status:
  - Observation: the anchors, tables and FDE extents in [`validation.txt`](validation.txt) and the
    records in [`oracle.tsv`](oracle.tsv). Each record comes from running the deploy dispatcher
    `0x2c47660` from its real entry until it returns, in `tools/x86_115.py`. The interpreter only
    reads the ELF; the captured node is never executed.
  - Inference: the role names of the bodies, and reading result byte 0xe as success and 0xf as
    error.
  - Open: what the word at result +0x28 means for status 0x158 (see below).
  - The Rust function is independently written and only compared with the oracle.
- Scope included: raw 11 from the dispatcher entry. That covers the payload arm `0x2c47994`, the
  row lookup `0x446af70`, the authorization checks, the raw 11 body `0x2c489c7`, the second lookup
  `0x446b070`, the apply step `0x448cad0` with the 26 functions it reaches, and the dispatcher's
  return. Rows are Main plus one or two HIP-3 rows, with packed ring maps and one-leaf address sets.
- Scope excluded:
  - the exchange code that calls the dispatcher and uses its result;
  - an empty row vector (`0x446af70` then panics on the empty name), wrapped or B-tree maps, and
    caller kinds other than deployer, sub-deployer and stranger (the authorization packet
    `RE-010-node115-dex-disable-precedence/authorization-emulation` covers raw 11 with four
    callers on six row kinds);
  - any progress gate.

## Answer

The dispatcher returns byte +0 = 0xe on success. On an error it returns 0xf with the status word
at +0x10. For raw 11 it checks, in this order:

| # | check | code | result |
| --- | --- | --- | --- |
| 1 | DEX name longer than 100 bytes | payload arm `0x2c47994` (raw table `0x60a7a8[11]`): `cmp rcx, 0x64; jbe` at `0x2c4799d` | 0x158 |
| 2 | no HIP-3 row has the name (exact bytes; a prefix fails) | `0x446af70` through GOT `0x64e6a68` at `0x2c47a0d` | 0x156 |
| 3 | the name selects Main (only the empty name does: row 0) | authorization, selector 0x17 | 0xf3 |
| 4 | the row's disabled byte is 1, 2 or 3 (before the owner check) | authorization | 0x178 |
| 5 | the caller is not the deployer; a sub-deployer of `SetOracle` is refused too | owner-only selector 0x17 | 0xf3 |
| 6 | more than 100 items | raw 11 body `0x2c489c7` (body table `0x60a848[11]`): `cmp r14, 0x65; jb` at `0x2c489db` | 0x158, item count at +0x28 |
| 7 | name longer than 100 bytes again | `cmp rbp, 0x65; jb` at `0x2c49cf0` | never reached: check 1 has the same bound |
| 8 | row by name again, then the apply step | `0x446b070` through GOT `0x64e6c18` at `0x2c4a7a4`; `0x448cad0` through GOT `0x64e7c68` at `0x2c4a7ef` | its 0xf0 message (+0x20 ptr, +0x28 len), or 0xe at `0x2c4b0a1` |

Rows 1, 2 and 5 come before authorization or are part of it. So a stranger sending a 101-byte
name gets 0x158, while a stranger sending 101 items gets 0xf3. The item limit counts refused
items too: 100 refusals over all 23 actions succeed and leave the table as it was, because the
apply step drops the empty sets its `or_default` made. Check 6 also comes before the apply step
when applying would matter: a grant of B followed by 99 refusals (100 items) succeeds with
9:{A,B}, while the same grant or a grant to the deployer Z followed by 100 refusals (101 items)
gets 0x158 with 101 at +0x28 and leaves 9:{A}. Under the item-bound control below, those two
101-item lists reach the apply step and give 0xe with 9:{A,B} and the deployer 0xf0 message.

The word at result +0x28 differs between the two 0x158 checks. The raw 11 body stores the item
count there (`mov [rbp+0x28], r14` at `0x2c48a05`). The payload arm jumps to the shared error join
`0x2c48472`, which stores R12 there (`0x2c484f4`). R12 holds the raw tag
(`movzx r12d, byte [rcx]` at `0x2c47690`), so name rejections show 11. That join also stores R15,
RDX and RBP at +0x18, +0x20 and +0x30.

Check 7 is live code that check 1 hides. With only the arm bound raised (`0x2c479a0` 0x64 → 0x65),
`name-101` gets 0x158 with 101 at +0x28 from the body. `name-101-items-102` then gets 0x158 with
102, because the body counts items first. With the body bound raised too (`0x2c49cf3` 0x65 →
0x66), `name-101` succeeds.

## Evidence

[`validation.txt`](validation.txt) lists the FDE extents and SHA-256 of the 30 bodies (the
dispatcher, `0x446af70`, `0x446b070`, the status drop `0x44e0810`, and the 26 of
`RE-010-node115-sub-deployer-table-insert`). It also lists six decoded anchors and both raw-table
entries for raw 11. All 30 bodies execute and no other code runs. 29 vectors take 220,221 steps.
The context is zero except for the row vector at +0x7c0 (cap, ptr, len; 0x510-byte rows).
Every row has deployer Z.

| vector | rows (Main first) | caller | name | items | #115 |
| --- | --- | --- | --- | --- | --- |
| ok-grant, ok-no-items, revoke-to-empty | abc 9:{A} | Z | abc | +9:B; none; -9:A | 0xe: 9:{A,B}; 9:{A}; empty |
| items-100, items-101 | abc 9:{A} | Z | abc | 100 or 101 refusals | 0xe (9:{A}); 0x158, 101 |
| items-100-grant-first | abc 9:{A} | Z | abc | +9:B, then 99 refusals | 0xe: 9:{A,B} |
| items-101-grant-first, -deployer-first | abc 9:{A} | Z | abc | +9:B or +9:Z, then 100 refusals | 0x158, 101 |
| items-101-stranger, -unknown-dex, -disabled | abc 9:{A} (state 1 for -disabled) | B; Z; Z | abc; qqq; abc | 101 refusals | 0xf3; 0x156; 0x178 |
| name-100 | N×100 | Z | N×100 | +9:B | 0xe: 9:{B} |
| name-101, -items-102, -stranger, -unregistered | N×101 (abc for -unregistered) | Z; Z; B; Z | N×101 | +9:B or 102 refusals | 0x158, 11 |
| unknown-dex, prefix-name, empty-name | abc 9:{A} | Z | qqq; ab; "" | +9:B | 0x156; 0x156; 0xf3 |
| user-, validator-disabled, migrated | abc state 1, 2, 3 | Z | abc | +9:B | 0x178 |
| disabled-stranger, stranger, sub-deployer-caller | abc (state 1 for the first) | B; B; A | abc | +9:B | 0x178; 0xf3; 0xf3 |
| deployer-item, too-many, duplicate | abc 9:{A} | Z | abc | +9:Z; +9:B +9:C +9:D; +9:B -9:B | 0xf0 with the apply step's message |
| second-row | abc 9:{A}; xyz 10:{B} | Z | xyz | +10:C | 0xe: 9:{A}; 10:{B,C} |

No rejection changes any map (checked by `verify.py`).

## Negative controls

- **Code bytes:** 6 of 6 patches change records. `validation.txt` shows the new results.
  - item bound at `0x2c489db` +1: 3/29 (`items-101` and `items-101-grant-first` succeed,
    `items-101-deployer-first` gets the apply step's deployer 0xf0);
  - arm name bound at `0x2c4799d` +1: 4/29 (the body answers, as above);
  - arm and body name bounds +1: 4/29 (`name-101` succeeds);
  - apply-status `jne` → `je` at `0x2c4a7ff`: 10/29;
  - success byte 0xe → 0xd at `0x2c4b0a1`: 7/29;
  - owner-only `jne` → `je` at `0x2c483da`: 3/29 (non-owners reach the membership lookup
    `0x469e170`, which is not loaded here, so these runs halt).
- **Digest:** `verify.py` refuses an input with another digest.
- **Rust:** `mutate.py` changes one rule or the order of two checks in a scratch copy. All 10
  mutations fail the replay:
  - the item bound or the name bound raised to 101;
  - items checked before authorization, or before the name bound;
  - items checked after the apply step;
  - the name bound checked after the lookup, or after authorization;
  - sub-deployers authorized;
  - disabled rows accepted;
  - the owner checked before the disabled byte.

## Correction (review of 90f3108fb)

The first version had 26 vectors, and the only accepted 101-item list was `items-101`, whose 101
items are all refusals. Applying them changes nothing, so a Rust model that checked the item
count after the apply step passed all 26 records. Checking HEAD's 26-record oracle with the new
`items after the apply step` mutation reproduced this (9 of 10 mutations failed; that one
survived). The three `items-*-first` vectors were added from #115 runs. With them all 10
mutations fail. The 26 earlier records are unchanged.

## Reproduce

```sh
python3 research/work-items/RE-010-node115-set-sub-deployers-action/verify.py
sh research/work-items/RE-010-node115-set-sub-deployers-action/replay.sh
```

`verify.py` imports `research/work-items/RE-010-node115-sub-deployer-table-insert/verify.py` for
the apply step's bodies and the allocator models, so it checks that packet's 26 digests again.

## Implementation and comparison

`src/dex-registry/src/registry.rs` adds `SET_SUB_DEPLOYERS_MAX_LEN` (100),
`SetSubDeployersActionError` and `DexRegistry::set_sub_deployers(caller, dex, changes)`. The
function checks 1–6 in the order above and then calls `DexMetadata::set_sub_deployers`. Check 7
is not modelled, since it cannot fire after check 1.

`src/dex-registry/tests/set_sub_deployers_action_emulated.rs` replays all 29 records:

- it builds each record's registry with `register_main`, `register_hip3` and
  `SubDeployers::from_entries`, and checks the ring order;
- for a success, it compares every HIP-3 map afterwards;
- for an error, it checks the status, the count of `TooManyItems`, the apply-step message, and
  that no map changed;
- for the name rejections, it checks that the word is the raw tag 11.

## Results and limitations

- 29/29 records match. 30/30 bodies run, 6/6 code controls and 10/10 Rust mutations are detected.
- The meaning of the 0x158 word is open. The Rust `DexNameTooLong` carries nothing, and
  `TooManyItems` carries the count.
- `pdi_by_name("")` returns `None` for an empty registry, so Rust returns `UnknownDex` where
  `0x446af70` panics. This was not emulated.
- **Next question:** which source error is status 0x158, and what is its word at +0x28? The raw
  11 body stores the item count there, but the payload arm's shared join `0x2c48472` stores R12,
  the raw tag. Answered in
  [`RE-010-node115-set-sub-deployers-status-text`](../RE-010-node115-set-sub-deployers-status-text/README.md):
  0x158 is action-error tag 344, `Invalid input length`, and neither the message wrapper `0x25f77a0`
  nor the drop `0x2df6730` that the consumer `0x2c70fe0` runs reads the word. The adapter
  `0x29467e0`, which builds this packet's action image from `Hip3DeployAction` variant 11, is
  covered by
  [`RE-010-node115-set-sub-deployers-adapter`](../RE-010-node115-set-sub-deployers-adapter/README.md);
  entered there, the dispatcher gives the same `oracle.tsv`.
