## RE-002 / #11389 (p09): rmp-serde writers of the AgentTracker and SubAccountTracker IndexMap fields

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Components: exchange (AgentTracker); dependency `vendored-crates` (rmp-serde 1.3.0,
rmp 0.8.15, serde 1.0.228, indexmap 2.7.1, chrono 0.4.38). Static analysis only: the captured node is read, never
executed. Status: partial, no gate is claimed.

**Result.** Three node functions match one rustc 1.95.0 build of rmp-serde's `Serializer::collect_seq` over an indexmap
`serde_seq` field, written with `rmp_serde::to_vec_named` (`Serializer<&mut FallibleWriter, StructMapConfig>`). Every
byte outside relocation fields is equal (7,087 raw-equal bytes) and every operand binds. 3 windows, 7,432 B, newly
registered in `research/byte-windows/dep-rmp-agent-tracker-p09.json`. Numbers: [offline.log](offline.log).

| start | bytes | field (caller) | harness pair type |
|---|---|---|---|
| 0x5272000 | 3,837 | AgentTracker user_to_extra_agents (0x4d6fce0) | (User, Vec<ExtraAgent>) |
| 0x52a0ac0 | 1,438 | AgentTracker agent_to_user (0x4d6fce0) | (H160, User) |
| 0x52d8d30 | 2,157 | AgentTracker address_to_nonce_set (0x4d6fce0) | (User, NonceSet) |

The same build also gives code equal outside relocations, with consistent referents, for 0x52c9980 (2,125 B,
AgentTracker user_to_main_agent, pair (User, MainAgent)) and 0x52b5fc0 (1,438 B, SubAccountTracker
sub_account_to_master, caller 0x4d6e720, pair (User, User)). Both were registered from compiled source by
RE-002-i3929-rmp-map-seqs (with layout stand-in types) while this packet was waiting to land, so they are not
registered or counted here.

## Observations (from the binary)

- 0x4d6fce0 (registered, exchange, "AgentTrackerRmp") writes the keys user_to_main_agent, user_to_extra_agents,
  agent_to_user, address_to_nonce_set and user_to_pending_agent_removals with write_str 0x57cf860, each followed by
  one call: 0x52c9980, 0x5272000, 0x52a0ac0, 0x52d8d30 and 0x52a7fc0. Each of the first four has that one caller.
- 0x4d6e720 (registered, vaults) writes user_to_sub_accounts (then calls 0x52962f0) and sub_account_to_master (then
  calls 0x52b5fc0, its only caller).
- Every writer has the rmp-serde known-length path (write_array_len 0x57ceba0) and the unknown-length path that buffers
  into a `Serializer<Vec<u8>, DefaultConfig>` (write_array_len 0x57cee80, MaybeUnknownLengthCompound end 0x5306e90).
  In the buffered path the config loads come after the `Vec::with_capacity(128)` allocation of
  `UnknownLengthCompound::from`.
- User keys go through `Tuple::serialize_element` 0x531fe80 (direct) and 0x5320910 (buffered) in 0x5272000,
  0x52c9980, 0x52d8d30 and 0x52b5fc0 (key and value there). In 0x52a0ac0 the key goes through 0x53231c0 / 0x5324830
  and the value through 0x531fe80 / 0x5320910. 0x53231c0 and 0x531fe80 have identical code (357 B), so the
  agent_to_user key is a type other than the User of the other keys, with the same encoding. The harness uses the bare
  H160 there.
- The user_to_main_agent value is written by 0x4d6eb40 (direct, 374 B) and 0x4d6ecc0 (buffered, 549 B): keys "v"
  (chrono NaiveDateTime through 0x5307510, only when a flag at +0xb is 1) and "a" (hex address).
- The address_to_nonce_set value goes through rmp-serde `serialize_newtype_struct` (0x52fcf20 / 0x52f8f80, with the
  `_ExtStruct` name check), so it is a newtype with derived Serialize; its inner sequence is written by 0x4ff20e0.
  `src/l1-shared/identity/nonce_set_downstream` shows the type as `NonceSet(VecDeque<u64>)`.

## Build

`harness/` derives from the AgentTracker extra-agents harness of vendored-crates-p07 (packet
RE-002-i3929-rmp-agent-tracker-extra-agents, which matches the 0x22304b0 / 0x415c1d0 copies built with rmp 0.8.14). Changes:
a five-field AgentTracker (`xt5`) with the field order of 0x4d6fce0, the value types `MainAgent` and `NonceSet`, an
extra `IndexMap<User, H160>` field, rmp 0.8.15, vendored indexmap / hashbrown 0.15.4 / equivalent, and module
`flat` in place of p07's patched rmp-serde. The crate has two build devices; they are not claims about the node:

- rmp 0.8.15 (the 0x52... copies). With rmp 0.8.14 the build gives the 0x22... copies instead.
- Module `flat`: one `#[serde(flatten)]` struct nested in another, written with `to_vec_named`. It calls
  `UnknownLengthCompound::from` at both serializer types, which keeps the config loads after the allocation as in the node.

Controls (`control.py`, logged): without module `flat` 0 of 3 targets are reached by an equal body; with rmp 0.8.14, 0 of 3.

## What is and is not proven

- Proven: code outside relocation fields for all three windows; 36 GOT slots, 5 panic locations, 2 constants, 43 call
  operands to library functions (25 to callees with equal code), 3 PLT-style calls.
- Not proven: 18 call operands go to library callees whose code differs from ours (rmp write_array_len / write_uint,
  Tuple serialize_element / end); they are bound by address only. The 8 stand-in operands are the harness Serialize
  impls of ExtraAgent (value writers of 0x5272000), which are not reconstructed here. The names MainAgent and NonceSet
  and the agent_to_user key type are inferred.
  Exception tables are not compared.
- Not covered: 0x52a7fc0 (user_to_pending_agent_removals, 4,248 B; our closest body is 4,292 B, 0.974 of mnemonics) and
  0x52962f0 (user_to_sub_accounts, 3,805 B). 0x5290590 (2,125 B, called from abci 0x5676590) has the code of 0x52c9980
  but another value writer (0x547a880); it is left to the differing-callee copy registration.

## Replay

```sh
p=research/work-items/RE-002-i11389-rmp-agent-tracker-p09
python3 $p/rebuild.py                         # rechecks the stored record
python3 $p/rebuild.py --build $TMPDIR/rb      # fresh build; must equal the stored record
python3 $p/control.py $TMPDIR/ctl             # control builds: 0 of 3 each
python3 tools/run_tests.py --only tests/test_rmp_agent_tracker_p09_115.py
```

MIT licensed.
