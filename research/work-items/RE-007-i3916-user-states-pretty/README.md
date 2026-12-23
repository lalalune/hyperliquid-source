# RE-007 / 3916 · Clearinghouse UserStates pretty JSON writer (0x446b620)

Risk (clearinghouse) code from the risk 3916 part list. Linux x86-64 node 115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Registry: The registered window for this extent is node115-risk-user-states-pretty-446b620 (packet RE-007-i3916-clearinghouse-pretty, landed first). This packet is an independent reproduction and adds no window or credit.
Addresses are ELF virtual addresses in hex, ends exclusive. Static analysis only. No gate change.

| Function | Bytes | Raw equal | Equal outside relocation fields | Relocations |
| --- | ---: | ---: | ---: | --- |
| 446b620..446b831 | 529 | 458 | 449/449 | 4 key literals; calls 4663f30, 4713ba0, 4614d00, 4649840, 4664840, 44f4610, 44f4ad0, 44f4f10, 43bd910 (2); GOT serde_json `Error::syntax` 5c54800, `core::panicking::panic` 1680e60, add overflow panic 1681da0; `unreachable` message literal; serde_json ser.rs Locations 664:42 and 2022:9 |

[verify.py](verify.py) builds the [probe](probe/) workspace twice from clean (Rust 1.95.0, ThinLTO,
opt-level 3, overflow checks, codegen units 16 in every crate, tikv-jemallocator 0.6.0, the repository
vendored serde 1.0.229, serde_json 1.0.154 with `raw_value` and `unbounded_depth`, and indexmap 2.10.0,
all dependencies from repository paths, offline and locked). It checks that both builds are identical
and compares the function with node 115 outside its 20 relocation fields. It also checks every
relocation destination in the target: the FDE of each direct call, the GOT relocation of each
indirect one, the bytes of every literal and the file, line and column of both Locations. Eleven
corrupted inputs are rejected. The serde_json source path is remapped to
`/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json`, the path node 115 records. The raw output is
[offline.log](offline.log). `tests/test_user_states_pretty_115.py` rechecks the committed body
against the binary without building.

## Observations

* One direct caller, 4482279 in 4482170..44826af. That function writes the keys `meta` and
  `user_states` (literals at 459ef4 and 7d07c9), so it is the pretty writer of the struct that holds
  this one.
* PrettyFormatter object: indent increment with the ser.rs 2022:9 overflow check, `{`, then six keys
  in this order: `user_to_state` (value +0, through 4663f30), `users_with_positions` (+0xb0, key
  through `serialize_key::<str>` 4713ba0, `: ` written inline, value through the BTreeSet sequence
  writer 4614d00, then `has_value`), `check_all_users_for_liquidatables` (+0xe0, through the shared
  `serialize_entry::<str, bool>` 4649840), `asset_to_oi_szi` (+0x90, through 4664840),
  `open_order_tracker` (+0x48, through 44f4610) and `ar` (+0xc8, through 44f4ad0). The last two
  are `SerializeStruct::serialize_field` copies whose key literal is folded into the callee
  (7d1665 and 7d1677 are referenced from there, not from this function). Then
  `SerializeStruct::end` 44f4f10.
* After each inline field the Compound tag is tested. A non-map Compound gives
  `Error::syntax(code 10, 0, 0)` (serde_json `raw_value` feature). The inline key path keeps the
  ser.rs 664:42 `unreachable!()`.

## Inferences

* The type is the clearinghouse `UserStates` that the state readers decode (field visitors in
  serde-field-visitors.json, compact writer 0x274e340 in fp-risk.json). Its Serialize field order is
  user_to_state, users_with_positions, check_all_users_for_liquidatables, asset_to_oi_szi,
  open_order_tracker, ar. The decoding harnesses in other packets list open_order_tracker before
  asset_to_oi_szi; the writer shows the order above, and the key literals sit in .rodata in the
  same order.
* Field offsets come out right only when `asset_to_oi_szi` is the two-variant node115 `L1Map`
  (copy of src/node115-base/src/l1_map.rs). A plain VecDeque newtype puts it at +0x48. That needs
  a 4-byte displacement at 446b70e, which adds 3 bytes.
* With 1 to 5 codegen units in the `book` crate the function differs (inlining or the `{` length
  store: `inc qword [len]` instead of `inc rax; mov [len], rax`). 8 and 16 units give the target.
  The committed build uses 16 everywhere. The UserData writer 0x44851c0 from RE-006-i3916-user-data-pretty
  is still built here, and in exploratory builds it stayed at 182/182 normalized instructions at 16 units.
  It is not part of this packet's evidence.

## Unknowns and limits

* `PerpUserState`, the map key and value types, the `L1Map` Serialize impl and the
  `AbstractionReturns` newtype are stand-ins. They shape only the callees, none of which is
  compared here.
* The skip predicates (if any) and attributes of the original struct are unknown beyond what this
  function shows: no field is skipped.
* Ownership is risk (clearinghouse state) by type and caller chain.
