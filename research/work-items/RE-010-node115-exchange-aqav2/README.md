# RE-010 Aqav2 role authorization and stake category 2

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

What is the role of the address map at exchange +0x3968 in the
[stake inventory](../RE-010-node115-exchange-orchestration-map/)? It
stores Aqav2 authorizations in this exchange layout. The third stake
category counts the address once regardless of role. The new handler is
in `src/exchange/src/aqav2.rs`. The same registry supplies
`Exchange::check_stake_requirement` in `stake_requirement.rs`.
The older snapshot projection retains the names `in_special_user_set`
and `UserSetMembership` for compatibility.

## Observations

The three dispatch tables subtract 0x86 from raw action tag 0xda to
obtain entry 84. The [verifier](verify.py) checks the table targets,
payload adjustments, direct edges and literal addresses against the ELF.

| Path | Table and destination | Evidence |
| --- | --- | --- |
| Serializer | 0x6098bc → 0x2bd0f87 | 0x60c8e8 names `authorizeAqav2Role`. Action +8 goes to 0x29ac740 |
| Action | 0x609f00 → 0x2bda85f | 0x2bda86f calls 0x2c05370. After admission 0x2c05677 calls 0x2962880 |
| Inner action | 0x60a360 → 0x2bdbb39 | 0x2bdbb5c directly calls 0x2962880 with the same payload displacement |

0x29ac740 writes `AuthorizeAqav2RoleAction` and fields `token` at payload
+0 and `role` at +8. The latter reaches 0x29ac100 via 0x25b3720. Role
0 spells `technical`, role 1 spells `treasury`. The Rust path uses the
existing `action_wire::user::Aqav2Role` variants.

At 0x296289a the token ID must be below the length at +0xb8 (error
0xfa). A valid nonzero ID returns 0x101. 0x29628d4 addresses the map at
+0x3968. An existing 20-byte key returns 0x102 even with a different role.
For an absent key 0x29629f7 calls 0x2c59480 with ECX 2. Errors return
outer byte 0x0f and the live inner tag at +0x10. After 0x1a2 only,
0x2962a25 inserts the address, zero token and role using 0x2dc20c0,
then returns outer byte 0x0e. The compact row has stride 40, key at +0,
token at +24 and role at +32. Both this handler and 0x2c592c5 use
0x24c53b0 on the same map. The stake arm needs only key presence.

## Evidence

- Change types: non-ui
- Test results: [records.json](records.json) covers 664 cases, 544 successful
  insertions and 120 refusals, with 11 detected instruction mutations.
  Each refusal preserves the descriptor and every byte of the backing
  buffer. The script compares the action tag, error if present, subsequent
  stake membership and all sorted keys, tokens and roles. Success uses
  zero in the comparison stream for the inactive error field.
- Proof of change: [tests](../../../src/exchange/tests/aqav2.rs) exercise
  token and duplicate precedence, stake one below / equal to the
  requirement, both roles, and a second request after a successful write.
- Runtime logs: [validation.txt](validation.txt) includes bounded offline
  runs and concurrent build failures. Replay with
  `python3 -B research/work-items/RE-010-node115-exchange-aqav2/verify.py`
  from the root with the locked dependencies cached. Raw comparisons
  regenerate under `work/exchange115/aqav2-{inputs,target,rust}.txt`.

## Limits

The static evidence identifies the two callers. The differential starts
at the inner function with an admitted user, then interprets its stake,
lookup, insertion and movement paths. The [gate](../RE-010-node115-exchange-stake-gate/)
contracts apply, plus imported memmove at 0x64df568. The comparison uses
compact rings with spare capacity and lengths 0–63, including wrapping
moves and both directions of insertion. A single tree leaf is used for
duplicate lookup. Tree growth and conversion, the admission wrapper,
signatures, durable execution, inactive result bytes, allocator failure,
the semantics of other role consumers and full compiled identity remain
outside the claim. No catalogue window or milestone is added here.
