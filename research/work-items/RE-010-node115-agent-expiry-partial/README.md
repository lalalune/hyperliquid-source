# RE-010 #3914: agent-tracker expiry sweep 0x3be8660, PARTIAL rebuild (equal up to one register swap)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Function: FDE `[0x3be8660, 0x3be8984)` (804 B), component `l1-shared` (`l1/src/agent_tracker.rs` by its callers and
data; it has no panic Location of its own). It is reached through the relocated slot `0x64e7900` from `0x2be3ecd`.
Its semantics were mapped earlier in `RE-001-node115-agent-erase-source/pending-cleanup` and `RE-010-i3929-agents`.
Nothing is executed.

Status: **partial, not a match.** No byte window is registered. `verify.py` builds `harness/` twice with Rust 1.95.0,
disassembles the probe symbol `expire_3be8660` and the target body with Capstone, maps every call and GOT reference to
a callee name, sets alignment nops aside and compares instruction by instruction:

| measure | value |
| --- | --- |
| size | 804 = 804 |
| instructions (padding excluded) | 160 = 160 |
| identical after callee mapping | 152 |
| differ only by the register pair rbp/r13 | 8 (indexes 34, 42, 78, 83, 97, 101, 106, 108) |
| any other difference | 0 |
| callees bound | 9 direct/PLT callees and 2 GOT slots, in the same order |

The target keeps the `protected` entries pointer in `rbp` and `&agent` in `r13`; the rebuild assigns them the other
way round. An `r13` base needs a REX prefix (two `movdqu/movd 0x48/0x58(base)` loads), and a shorter alignment nop in
the rebuild absorbs the two extra bytes, so the sizes agree but the raw bytes do not. `verify.py` pins this result and
fails if it changes, so a later fix can promote the packet to an identity packet with a registry row.

## Observations (binary-backed, in offline.log / records.json)

- Arguments: `rdi` tracker, `rsi` `&NaiveDateTime` (now), `rdx` a second `IndexMap` (caller passes exchange `+0x968`).
- `IndexMapCore::retain_in_order` `0x3ed2e10` on tracker `+0x120` receives the closure environment as two pointers:
  the address of a stack slot that holds `now` (so the closure captures `&now`) and the address of a fresh `BTreeSet`.
- `BTreeMap` `IntoIter::dying_next` `0x39094e0` walks the collected set of 20-byte keys; the iterator reuses the set slot.
- Per key: tracker `+0x90` map (entries `+0x98`, len `+0xa0`, hasher `+0xc8`): len 1 -> inline 20-byte compare, then
  `len = 0` and `erase_index` `0x3ec5d20`; otherwise `IndexMap::hash` `0x4717440` and `IndexMapCore::swap_remove_full`
  `0x3ed4360`. That is `IndexMap::swap_remove` with `pop` inlined.
- Then the second map (bucket 0x60, key at `+0x48`): len 1 -> inline compare, len 0 -> absent, else `0x4717440` and
  `IndexMapCore::get_index_of` `0x3ed26e0`. If absent, `IndexMap::swap_remove` `0x4715f30` on tracker `+0xd8` and the
  returned `VecDeque<u64>`-shaped value is freed with `sdallocx(ptr, cap*8, 0)`.
- Unwind: `drop_in_place<BTreeSet>` `0x3935f50`, drain via `dying_next`, `_Unwind_Resume`, `panic_in_cleanup`.

## Inferences (what the harness needed; reproduced by the build, not proven unique)

- Source shape: `let expired = Self::expired_agents(&mut self.pending, now); for agent in expired {
  self.agent_to_user.swap_remove(&agent); self.clear_nonces(agent, protected); }`, with `expired_agents` building the
  set inside `pending.retain(|_, set| { set.retain(|(agent, until)| if until.le(&now) { insert; false } else { true });
  !set.is_empty() })`, and `clear_nonces(user: User, ..)` calling a by-value `is_protected(protected, user)` before
  `self.nonces.swap_remove(&user)`. The by-value helpers give the two key copies the target makes before the check;
  `until.le(&now)` gives the `&now` capture (`until <= now` captures by copy); the helper taking `&mut self.pending`
  gives the target address order.
- Types: `User([u8; 20])` hashing only its bytes (as in the erase packet), `agent_to_user: IndexMap<User, User>`,
  `nonces: IndexMap<User, NonceSet(VecDeque<u64>)>`, `pending: IndexMap<User, BTreeSet<(User, NaiveDateTime)>>`,
  the second map `IndexMap<User, Usage([u64; 8])>`. `Usage` is a layout stand-in (64-byte value).
- Build-environment stand-ins, not claims about the real crate: a 600-arm `filler` function keeps `mod agent_tracker` as
  its own codegen unit (`codegen-units = 3`), so `pop` is inlined and the indexmap core functions stay outlined; sibling
  users (`drop_nonces`, `owner_of`, `usage_of`, `touch_usage` = `insert`) give the outlined callees the extra callers
  they have in the node. `touch_usage` must use `insert`, not `entry`, or hashbrown `find` gets a second caller and is
  no longer inlined into `get_index_of`.

## Unknowns

- The source or build detail behind the rbp/r13 assignment (same use counts on both sides; register allocation
  tie-break). Tried: loop forms (`for`, `while let`, `into_iter`), helper parameter orders, `#[inline]` on helpers,
  `get_index_of().is_some()`, drop forms of the removed nonce set; none changes it.
- Real names of the maps and the second map value type.

## Replay

`python3 -B research/work-items/RE-010-node115-agent-expiry-partial/verify.py` prints the comparison (~60 s).
`--write` regenerates `records.json` and `body.bin`. Test: `tests/test_l1_shared_agent_expiry_partial_115.py`.
