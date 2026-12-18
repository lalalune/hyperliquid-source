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
Use `--write` to save the live report and body under `work/RE-010-node115-agent-expiry-partial/`.
Run `python3 -B -m unittest tests.test_l1_shared_agent_expiry_partial_115` for the controls.

## Checkout-dependent expiry call

With Rust 1.95.0, an alternate checkout failed the original report comparison. Three offline links
had `e8 b5 68 00 00`, `e8 b5 6c 00 00` and `e8 75 65 00 00` at caller offset `+0x1b6`.
All 800 bytes outside that rel32 operand agreed. The target instruction at `0x3be8816` is
`e8 45 bb 2e 00` and reaches FDE `[0x3ed4360,0x3ed463e)`.

An auxiliary link in each of two roots retained the caller byte for byte. From this directory run
`cargo +1.95.0 rustc --offline --locked --release --manifest-path harness/bin/Cargo.toml --target-dir ../../../work/expiry-link -- -Clink-arg=-Wl,--emit-relocs`.
In `readelf -Wr ../../../work/expiry-link/release/hl_l1s_agerase_bin` the operand at `+0x1b7` has
`R_X86_64_PLT32` with addend −4. The order of the 734-, 831- and 1012-byte
`IndexMapCore::swap_remove_full` specializations varies. Both live builds must call the unique
734-byte symbol. Its 17 four-byte references are listed in `REMOVE_FIELDS`. The verifier decodes
their positions and checks the remaining 666 bytes against the same digest in both probes and #115.
References within that helper are outside this comparison. The full expiry caller must agree across
the two builds. The original report and body retain their separate SHA-256 pins. Replaying the report
uses the archived body hash only after the live call and every other caller byte pass.

## RE-010 #3914 · Later cleanup and unwind placements

On da57a06d23 the saved caller comparison failed even after the validated
`swap_remove_full` call. Two checkout roots reproduced four more changed
operands. The original report, body and comparison log remain intact.
The [static replay](placement.log) includes both ordinary links and two
auxiliary `--emit-relocs` links. These auxiliary callers differ in GOT
placement from the ordinary links. All four agree with the archive at all
784 bytes outside these five fields. The retained relocations have addend −4.

| Rebuilt operand | Relocation | #115 operand and destination |
| --- | --- | --- |
| +0x1b7 | PLT32 | +0x1b7 to 0x3ed4360 |
| +0x296 | GOTPCREL | +0x294 through 0x64df4a0 to 0x635de30 |
| +0x2e9, +0x320 | GOTPCREL | same offsets through 0x64df4c0 to 0x1680cab |
| +0x31a | PLT32 | +0x31a to 0x63f0a50, `_Unwind_Resume` through 0x64ee178 |

The live check predicts the five signed displacements in both ELF files
and compares all 804 bytes. The GOT slots must uniquely relocate to the
named probe functions. The cleanup panic is 20 bytes. The 152-byte probe
`_rjem_sdallocx` differs in extent from the 165-byte target helper.
The unwind stub must resolve to the actual import via `JUMP_SLOT`.
The earlier register swap still shifts the first GOT call by two bytes.
The 152 identical and eight swapped instructions remain a partial result.
No helper equivalence or registration is claimed.

Run the existing offline build and then `python3 -B $p/link_controls.py work/expiry-log-build/release/hl_l1s_agerase_bin`
from the repository root with `p` set to this packet. The controls mutate
each displacement byte and corrupt the import, stub, function names and
relative relocation. The binary is read as data only.
