# RE-010 issue 3914: primary-agent approval write `0x3be8990` (PARTIAL)

Component `l1-shared` (issue 3914, gate `identity`). Target: Linux x86-64 node 115 `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The node binary is never executed.
Status: **partial**. No window is registered and no byte credit is claimed.

## Result (from `verify.py`, logged in `offline.log`)

`probe/` (`cargo +1.95.0 build --offline --locked --release`; opt-level 3, ThinLTO, overflow checks,
`codegen-units = 4`; only dependencies vendored in this repository) builds a `Tracker::approve` of 1,073 bytes, the
size of the complete FDE `[0x3be8990, 0x3be8dc1)`. Two builds are byte-identical. After in-body branches become
instruction indexes, direct callees become symbol classes, GOT slots become the symbols their RELATIVE relocations
point at, and rip-relative data loads become the bytes they read, 226 of 230 instructions are equal. The 15 direct
calls pair one-to-one over 10 distinct target/probe callee addresses (`distinct_callee_pairs`).

Residue: the two tests of the `Option<MainAgent>` tag (after `swap_remove` and after the primary `insert`). The
target uses `testb $0x1,(%rsp)` (`f6 04 24 01`) and the rebuild `cmpl $0x1,(%rsp)` (`83 3c 24 01`); each following
near `jcc` has the inverted condition with the same displacement. Both forms branch to the same instruction for the
same tag, so behavior is equal, but 6 bytes differ (`records.json`, `residue`).

## Observations

- Arguments: `rsi` tracker, `rdx` &owner, `rcx` &now, `r8` &next primary agent; the `u16` result is written to `rdi`
  (`0x1a2` = Ok, `0x54` = rejection).
- Tracker layout used by the code: primary map `IndexMap<User, MainAgent>` at `+0x0`, reverse map
  `IndexMap<Agent, User>` at `+0x90`, pending map `IndexMap<User, BTreeSet<(Agent, NaiveDateTime)>>` at `+0x120`
  (hashers at `+0x38`, `+0xc8`, `+0x158`).
- Zero key: `swap_remove` of the owner primary (`0x4715c00`). Known key: reverse `get` (`0x4716b00`), the bound user
  must equal the owner and the current primary key must equal the new key, otherwise `0x54`; then the primary is
  re-inserted (`0x3eca380`) with no follow-up. New key: reverse insert (`0x3eccdb0`) then primary insert
  (`0x3eca380`). A displaced primary schedules `{(old key, now + 6 s)}` (BTreeSet insert `0x3900d60`, pending
  insert `0x3eca790`, drop of the replaced set `0x392ffe0`), the same tail as the erase `0x3be79a0`.

## Inferences (what the source needs to reach this shape)

- `next.address == Address::zero()` with a `const fn zero()`: comparing with an inline `Address([0; 20])` literal
  folds into a scalar OR chain instead of the target SIMD compare against a zeroed stack slot.
- `user != owner` and `next.address == m.address` operand order (loads in target order).
- hashbrown feature `inline-more` (feature unification in the node dependency graph is the likely source): without
  it `erase_index` is MIR-inlined into `IndexMapCore::pop`, which pushes `IndexMap::swap_remove` under the inline
  threshold and it is inlined into `approve`; the target keeps `erase_index` out of line (`0x3ec5d20`).
- Second users that keep helpers out of line as in the target: reverse-map `entry` (a second `RawTable::find`
  user, so `get_index_of` stays small and `get` stays out of line), primary `swap_remove`, and `pop` /
  `swap_remove_index` users.
- `codegen-units = 4`: in this small probe it gives the target CGU split; the probe binary also keeps the erase
  `0x3be79a0` shape of `RE-010-node115-agent-erase-identity` (not re-verified here; that packet holds its evidence).

## Unknowns

- Why the target keeps the tag test as `testb` (bit test of the loaded tag). The rebuild LLVM IR before
  instruction selection has `trunc nuw i32 ... to i1` after a load with range metadata; source-level variants
  (`if let`, `let else`, `is_some`, by-reference matches, destructuring) did not change it.
- The probe CGU split is sensitive to the size of unrelated code (for example extra checks in `main`), so the
  configuration is a reproduction recipe, not a claim about the node build layout.
- Names (`approve`, `Tracker`, `MainAgent`) are inferred.

## Replay

`python3 -B research/work-items/RE-010-node115-agent-approve-partial/verify.py` (about 15 s, needs `cargo +1.95.0`);
`--write` regenerates `records.json` and `body.bin`. Test: `tests/test_l1_shared_agent_approve_partial_115.py`.
Promotion path: when the residue closes, `verify.py` fails on purpose (pinned residue); then register the window
under `l1-shared` and rename the packet to `*-identity`.
