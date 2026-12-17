# RE-010 #3920: Which #115 code inserts a granted sub-deployer into the `sub_deployers` ring, and does it drop actions whose set becomes empty?

- Component ID: `dex-registry` (issue #3920).
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: base `e11a91fd94681ea0d724259b9c01dfc7f04097e5` (origin/main when
  the trace began). No reference source was used.
- Claim status:
  - Observation: the static anchors, FDE extents and strings in [`validation.txt`](validation.txt) and
    the records in [`oracle.tsv`](oracle.tsv). Each record comes from running `0x448cad0` and the
    code it reaches from their own bytes in `tools/x86_115.py`. The interpreter only reads the ELF;
    the captured node is never executed.
  - Inference: the role names in `verify.py` (entry, `or_default`, VecDeque insert and retain,
    address-set insert, remove, clone and drop), the 22-byte item layout (`allowed` +0, action +1,
    user +2..+0x16, read at `0x469e47f..0x469e4ac` with stride `0x16` at `0x469e46d`), and the
    B-tree thresholds of the map entry, which no vector reaches.
  - The Rust methods are independently written and only compared with the oracle.
- Scope included:
  - the callers of the rank binary search `0x4552d70` and the B-tree search `0x35bf6c0`, statically;
  - the raw 11 (`setSubDeployers`) body from the dispatcher's post-authorization table `0x60a848`
    to the apply step, statically;
  - the apply step `0x448cad0` and the change loop `0x469e2e0` with all 26 functions they reach, run
    on ring-form maps (rank order, packed and wrapped) whose address sets are one-leaf B-trees.
- Scope excluded:
  - the B-tree form of the map (64 or more actions; unreachable with 23 actions) and `0x35bf6c0`;
  - the raw 11 checks before `0x448cad0` (item count, DEX name, row lookup), anchored statically
    only; the dispatcher's owner-only authorization for raw 11 (in
    `RE-010-node115-dex-disable-precedence/authorization-emulation`);
  - the DEX creation path `0x4469de0`, the other caller of the map entry;
  - any progress gate.

## Answer

Besides the membership lookup `0x469e170`, both searches have one direct caller: the map entry
`0x3cc80a0` (`0x3cc81bd` and `0x3cc8307`). It has two callers. The DEX creation body `0x4469de0`
(called through GOT `0x64e7c28`, see `RE-010-node115-dex-disable-precedence/creation-collateral`)
builds a fresh map and, when bit 0 of a flag byte is set (`0x446a438`), inserts one 20-byte user
for `SetOracle` (tag 9, `0x446a471..0x446a48e`). `RE-010-node115-dex-disable-precedence/creation-schema`
traces that flag and user to the oracle-updater option (creation argument +0x38 and +0x39), as
`DexRegistry` assumes when it calls `grant` during registration. The other is
`0x469e2e0` (`0x469e674`, `0x469e76e`), whose only caller is `0x448cad0` (`0x448cb46`). The deploy
dispatcher reaches `0x448cad0` only through GOT `0x64e7c68`: `0x2c4a7ef` in `0x2c47660`, and the
twin dispatchers at `0x55afbcd` and `0x55b58cd`. Raw 11 is `setSubDeployers`: entry 11 of the body
table `0x60a848` is `0x2c489c7`. That body refuses more than 100 items (`0x2c489db`) or a DEX name
longer than 100 bytes (`0x2c49cf0`) with 0x158, looks the row up by name (GOT `0x64e6c18` =
`0x446b070`), and calls `0x448cad0(out, row, &items)`.

`0x448cad0` returns 0xf3 for a Main row (+0x378 == 2^63). For a HIP-3 row it calls
`0x469e2e0(out, schema+0x50, items, n, &Some(schema+0x70))`, the map and the deployer. On 0x1a2 it
drops the old map and stores the returned one at schema+0x50; on a rejection the old map stays. It
frees the item Vec either way. `0x469e2e0` works on a clone of the map:

| step | code | effect |
| --- | --- | --- |
| deployer | `0x469e4b7..0x469e4f1` | the item's user equals the deployer (allowed or not): 0xf0 `cannot set deployer as sub-deployer` |
| repeat | `0x469e51b..0x469e54b` | (action, user) already seen in this list (allowed or not): 0xf0 `duplicate sub-deployer` |
| entry | `0x3cc80a0` | ring: rank binary search `0x4552d70` (rank `k < 8 ? 15 : k - 8`, ties by byte) |
| or_default | `0x3f195e0` | missing action: VecDeque insert `0x4547e30` of a 32-byte `(action, empty set)` element at the searched index (`0x3f19656`) |
| allowed | `0x469e69b..0x469e75b`, `0x469e460` | the set is searched; an absent user is inserted (`0x3708fc0`) |
| refused | `0x469e788` | the user is removed from the set (`0x3903190`); the action stays |
| after the list | `0x469e7a4` → `0x3ce9710` | every action whose set is empty is dropped (VecDeque retain `0x454e780`, test of element +0x18) |
| limit | `0x469e9a2`, `0x469e9e0` | any set with more than 3 users: 0xf0 `too many sub-deployers` |
| success | `0x469ea97` | status 0x1a2 with the new map |

So the runtime insert keeps the rank order, and #115 does drop an action whose set becomes empty, but
not where `SubDeployers::revoke` does. The drop runs once, after the whole list, and covers every
action: an action that held an empty set before the list disappears too, even when no item names it
(`untouched-empty-set`, `no-items-empty-set`). A refused item for a missing action inserts an empty
set that the retain then removes (`revoke-absent-action`, `revoke-on-empty-map`). The three-user
limit applies to the table left after the list (`four-then-revoke` succeeds, `untouched-four-users`
fails). `SubDeployers::from_entries` keeps empty sets as the decoder `0x2da2f60` does, so a decoded
empty set survives until the next `setSubDeployers` on that DEX.

The entry also changes the map form, which no vector reaches: a B-tree with fewer than 32 entries is
turned back into a ring first (`0x3cc80ce`), and a missing action on a ring of 64 or more turns the
ring into a B-tree (`0x3cc81cb`).

## Evidence

[`validation.txt`](validation.txt) lists the FDE extents and SHA-256 of the 26 bodies, 16 decoded
call and compare anchors, the six strings (`0x7db323..0x7db393`, including `SetSubDeployerInput`,
`variant` and `allowed`) and the body-table entry. All 26 bodies execute. 38 vectors take 64,662
interpreter steps. Users are 20-byte values listed at the top of `oracle.tsv`; Z is the deployer.

| vector | map before | items | #115 |
| --- | --- | --- | --- |
| grant-new-action, -second-user, -present-user | -, 9:{A}, 9:{A} | +9:A, +9:B, +9:A | 9:{A}; 9:{A,B}; 9:{A} |
| grant-sorted-users | - | +9:C +9:A +9:E | 9:{A,E,C} (byte order; E = A with last byte 0x11) |
| grant-rank-middle, -front | 8 22 0; 14 0 | +14:B; +8:B | 8 14 22 0; 8 14 0 |
| grant-rank-star-last, -star-between | 8 22 0; 22 0 7 | +7:B; +5:B | 8 22 0 7; 22 0 5 7 |
| grant-many-actions | - | +5 +22 +0 +9 +8 | 8 9 22 0 5 |
| grant-wrapped-ring, -grow | ring cap 4 head 3; cap 3 head 2 | +10:D | 9 10 14 2 (grow and wrap copy run) |
| revoke-last-user, -one-of-two, -absent-user | 9:{A}; 9:{A,B}; 9:{A} | -9:A; -9:A; -9:B | empty; 9:{B}; 9:{A} |
| revoke-absent-action, -on-empty-map | 14:{A}; - | -9:A | 14:{A}; empty |
| revoke-middle-action, revoke-all | 8 9 22; 9 10 | -9:B; -9:A -10:B | 8 22; empty |
| grant-then-revoke | 9:{A} | +9:B -9:A | 9:{B} |
| untouched-empty-set, no-items-empty-set | 9:{} 10:{A}; 9:{} 14:{A} 3:{} | +10:B; none | 10:{A,B}; 14:{A} |
| no-items | 9:{A} 2:{B} | none | 9:{A} 2:{B} (0x1a2, same table) |
| three-users, four-users | 9:{A,B}; 9:{A,B,C} | +9:C; +9:D | 9:{A,B,C}; 0xf0 too many |
| four-then-revoke, untouched-four-users | 9:{A,B,C}; 9:{A,B,C,D} 10:{} | +9:D -9:A; +10:A | 9:{B,C,D}; 0xf0 too many |
| twelve-grants | - | 12 users for 9 | 0xf0 too many (the address-set leaf splits) |
| deployer-grant, -revoke, -after-change | 9:{A} | +9:Z; -9:Z; +9:B +10:Z | 0xf0 deployer, map unchanged |
| four-then-deployer, four-then-duplicate | 9:{A,B,C} | +9:D +10:Z; +9:D +9:D | 0xf0 deployer; 0xf0 duplicate |
| duplicate-grant, -grant-revoke, -apart | -, 9:{A}, - | +9:A +9:A; +9:A -9:A; +9:A +10:B -9:A | 0xf0 duplicate |
| same-user-two-actions, -star-and-outer | - | +9:A +10:A; +1:A +9:A | 9:{A} 10:{A}; 9:{A} 1:{A} |
| main-row | Main | +9:B | 0xf3 |

Every rejection leaves schema+0x50 as it was (checked by `verify.py`).

## Negative controls

- **Code bytes:** 7 of 7 single-byte patches change records:
  - deployer `Some` → `None` at `0x448cb27`: 4/38;
  - Main status 0xf3 → 0xf4 at `0x448caf1`: 1/38;
  - `allowed` test `je` → `jne` at `0x469e660` (grant and revoke swapped): 26/38;
  - seen-pair `je` → `jne` at `0x469e54b`: 11/38;
  - three users → four at `0x469e9a2`: 2/38;
  - `ret` at `0x3ce9710` (no retain): 7/38;
  - search-loop element rank `k - 8` → `k - 9` at `0x4552e86`: 1/38.
- **Digest:** `verify.py` refuses an input with another digest.
- **Rust:** `mutate.py` changes one rule at a time in a scratch copy of the crate. All 10 mutations
  fail the replay: empty sets kept; only named actions dropped (the `revoke` rule); four users
  allowed; the limit checked per item; the deployer refused only when allowed; repeats keyed by
  user, or with `allowed`; a Main row accepted; items applied one by one; the raw tag order.

## Reproduce

```sh
python3 research/work-items/RE-010-node115-sub-deployer-table-insert/verify.py
sh research/work-items/RE-010-node115-sub-deployer-table-insert/replay.sh
```

## Implementation and comparison

`src/dex-registry/src/sub_deployers.rs` adds `SubDeployerChange` (action, user, allowed),
`SetSubDeployersError` (tag 0xf3 or 0xf0 and the three messages), `MAX_SUB_DEPLOYERS_PER_ACTION`
and `SubDeployers::apply_changes(deployer, changes)`, which returns the new table and leaves the old
one alone. `src/dex-registry/src/schema.rs` adds `DexMetadata::set_sub_deployers(changes)`, which
refuses Main and stores the new table on success. The doc comments of `grant` and `revoke` now say
how they differ from #115; their behaviour is unchanged because other tests and packets use them.

`src/dex-registry/tests/sub_deployer_table_insert_emulated.rs` replays all 38 records. For each one
it decodes the map with `SubDeployers::from_entries` and checks that it is in the record's ring
order. It applies the items with `DexMetadata::set_sub_deployers` and checks the status and
message, or the new table with each set in order and its `encode_msgpack` bytes, or that the table
did not change. It also checks that `apply_changes` gives the same table.

## Results and limitations

- 38/38 records match. 26/26 bodies run, 7/7 code controls and 10/10 Rust mutations are detected.
- Not run: the map's B-tree form, `0x35bf6c0`, the B-tree limit check at `0x469e981`, and address
  sets of more than one level in a result.
- The raw 11 checks before `0x448cad0` (at most 100 items, a name of at most 100 bytes, the row
  lookup) are read from the bytes but not emulated or modelled in Rust.
- **Next question:** what does the raw 11 body `0x2c489c7` return for more than 100 items, a DEX
  name over 100 bytes or an unknown DEX (`0x446b070`), and which response does the dispatcher
  `0x2c47660` build from the 0xf0 and 0xf3 statuses of `0x448cad0`?
