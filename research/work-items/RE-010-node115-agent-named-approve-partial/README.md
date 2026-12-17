# RE-010 issue 3914: named-agent approval write `0x3be7200` (PARTIAL)

Component `l1-shared` (issue 3914, gate `identity`). Target: Linux x86-64 node 115 `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The node binary is never executed.
Status: **partial**. No window is registered and no byte credit is claimed.

## Result (from `verify.py`, logged in `offline.log`)

`probe/` (`cargo +1.95.0 build --offline --locked --release`; opt-level 3, ThinLTO, overflow checks, default codegen
units, hashbrown `inline-more`; only dependencies vendored in this repository) builds `Tracker::approve_named`.
Two builds are byte-identical. The complete FDE 0x3be7200..0x3be7996 is 1,942 bytes; the rebuild is 1,898 bytes.
Both have 397 instructions after padding. Instructions are compared by index after in-body branches become
instruction indexes, calls (direct or through a GOT slot) become callee classes, GOT slots become the symbols their
relocations point at, loads from read-only data become the bytes they read, and other rip-relative operands become
`ADDR` or `RIP`:

- strict: 290 of 397 instructions equal;
- with `rsp` displacements and the frame size masked: 390 of 397 equal.

All 26 calls are in the same order and form (direct or `call [GOT]`) and pair one-to-one over 18 target/probe
callee pairs. Residue (`records.json`, `stack_masked_residue`):

- frame `sub rsp, 0x128` (target) vs `0x108`: stack colouring in the probe shares slots that the target keeps apart
  (the 24-byte hash-key temporary at target `rsp+0x80` and the 32-byte `BTreeSet` temporary at `rsp+0xb0` fold
  into the low slots). This shifts most `rsp` displacements (the 100 strict-only differences) and turns 4
  `lea reg, [rsp+disp]` into `mov reg, rsp` (indexes 316, 333, 334, 380);
- one scheduling swap at the entry: `lea rdi, [rsi+0x90]` comes before the `r8` spill in the rebuild
  (indexes 21 to 23).

## Observations

- Arguments: `rdi` result (`u16` tag; `0x1a2` Ok), `rsi` tracker, `rdx` owner, `rcx` now, `r8` agent passed by
  reference but owned (`String` at +0, deadline at +0x18, address at +0x24, 0x38-byte rows), `r9` a `u64` bonus.
- Name length test `lea rax, [len-0x11]; cmp rax, -0x11; ja`: names of 1 to 16 bytes pass, others return `0x56`
  after freeing the name.
- Reverse-map `get` (`0x4716b00`) hit: `0x59`. Owner row `entry(owner).or_default()` (hash `0x4717440`,
  find `0x3ee6c20`, `insert_unique` `0x3ec6620`, bounds check through GOT `panic_bounds_check`).
- Row search by name (length compare, then `bcmp`). Found: the old address is kept, the row is overwritten (old
  name freed), `{(old address, now + 6 s)}` is built (`0x3900d60`) and stored in the pending map (`0x3eca790`; the
  replaced set is dropped by `0x392ffe0`).
- Not found: cap = `bonus * 2 + 3` with saturation. The owner is compared with three 20-byte addresses read
  unaligned from `.rodata` `0x7c936d`, `0x7c9381`, `0x7c9395` (`movdqu` + `movd`). Other owners at or above the
  cap force the `LazyLock` at `0x64f01c0` inline (state word `0x64f01d8`, slow path `Once::call` through GOT
  `0x64df9f0`) and return `0x5a` with the cap as payload. Otherwise `Vec::push` (grow through GOT `0x64e60b0`,
  RELATIVE to `0x43bbe90`).
- Both successful paths end with the reverse-map insert (`0x3eccdb0`).

## Inferences (source shape that reaches this code)

- `agent.name.is_empty() || agent.name.len() > 16` gives the `-0x11` range test; `len > 16` alone and
  `!(1..=16).contains(..)` give other compare forms.
- The three addresses are a `static` array in another module of the same crate: direct, unaligned, not
  constant-folded loads. A `const` folds them into aligned literal compares; a `static` in another crate goes
  through the GOT. Their bytes are source constants taken from the target `.rodata`; the `[DATA:..]` operands only
  confirm that the probe compares the same values.
- The `LazyLock` is a same-crate `static` in another module (direct access). Its initializer stays out of line in
  `found` (the base-crate initializer `0x1568de0`, see `RE-005-node115-lu-lazylock-value`).
- `Agent` and `Address` live in an upstream crate that already instantiates `Vec<Agent>::push`, so `grow_one` is
  reached through the GOT as in the target, with no `-Z` flags.

## Unknowns

- Which source shape gives the stack-slot sharing of the target. Other spellings of the found branch changed the
  frame but did not give the target layout (development notes, not replayed here).
- The probe CGU split is sensitive to unrelated code; the configuration is a reproduction recipe, not a claim about
  the node build layout. Names (`approve_named`, `Tracker`, `Agent`) are inferred.

## Replay

`python3 -B research/work-items/RE-010-node115-agent-named-approve-partial/verify.py` (about 10 to 30 s, needs
`cargo +1.95.0`); `--write` regenerates `records.json` and `body.bin`; `--probe` prints the comparison without the
pins. Test: `tests/test_l1_shared_agent_named_approve_partial_115.py`. The script pins the result and the residue
indexes, so an improvement fails it on purpose; when the residue closes, register the window under `l1-shared`.
