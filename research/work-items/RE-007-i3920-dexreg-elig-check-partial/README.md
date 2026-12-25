# RE-007 #3920 · Dex-registry eligibility check 0x2753840 / 0x5aed270: partial reconstruction (does not match)

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static ELF virtual addresses; the
captured program was never run.

- Component: `dex-registry` (#3920), part list `dex-registry-p01`. The owner is inferred from the neighbouring
  registered dex-registry accessors (0x2753750, 0x2753a70) and the state offsets; it is not proven.
- Extent: two FDEs `0x2753840..0x2753a6a` and `0x5aed270..0x5aed49a` (554 B each). Their normalized
  disassembly is identical (both copies give the same diff in `offline.log`). Direct callers: 0x22e585a,
  0x2894a69, 0x2d3a24e (first copy); 0x517aa38, 0x57ca11a, 0x5a215fe (second copy).
- Status: **partial, not a match.** `elig.rs`, built with rustc 1.95.0, is 550 B. 12 normalized
  instruction lines differ out of 139 (`offline.log`). No byte window is registered.

## Observations (from the target bytes)

- Arguments: sret out (rdi), state (rsi), `&[u8; 20]` (rdx), `u64` id (rcx), a word that is only tested
  for zero (r8), a bool (r9b), and a stack pointer whose byte at `+0xb99` is passed on.
- The result is a 0x28-byte enum with a u16 tag: 0x62, 0x75, 0x177 (no payload), 0xc8 (u32 at +4,
  32-byte callee error at +8) and 0x1a2 (success).
- `(r8 != 0) | flag` false gives tag 0x62.
- An inlined BTree search with u64 keys and zero-size values (keys at node+8, len u16 at +0x62, edges at
  +0x68) over the map rooted at state+0x4c8: found gives tag 0x75.
- state+0x378 equal to i64::MIN gives success.
- Indirect call through GOT slot 0x64e5a90 (R_X86_64_RELATIVE to 0x4488820, registered as
  `node115-risk-position-query-4488820`) with (state, copy of the 20-byte key, id, flag, ctx byte). Its
  32-byte result is success when word 0 is 0x800000000000001b. Otherwise tag 0xc8 is returned with that
  result as payload and u32 = id when id <= 9999, id + 100000 when id <= 99,899,999, else 0xffffffff.
- If len(state+0x110 map, at +0x120) < state+0x498, success. Otherwise a second inlined BTree search with
  20-byte keys (memcmp via GLOB_DAT slot 0x64dfb50; len at node+0xe6, edges at +0xe8) over state+0x110:
  found gives success, not found gives tag 0x177.

## Inferences used by the source

- The u64-keyed map is a `BTreeSet<u64>` and the address map a `BTreeSet<[u8; 20]>` (zero-size values).
- state+0x378 is an `Option<String>`-like field (None niche i64::MIN under rustc 1.95.0).
- The callee error has 27 data-less variants and one `(String, u64)` variant, so `Ok` is i64::MIN + 0x1b
  under rustc 1.95.0. rustc 1.97.1 places that niche at -1 instead, so labs must pin `+1.95.0`.
- Source shapes the bytes need (checked against the alternatives in a lab, not in this packet): bitwise
  `x.is_some() | flag` (`||` and `&&` give a sete/xor form), and the ctx byte bound in a `let` before the
  call (otherwise its load moves after the key copy).

## Unresolved (the 12 differing lines)

1. In the inlined `BTreeSet<u64>` search, #115 branches `je found` / `jmp descend`; this build branches
   `jne descend` / `jmp found`. Tried `get().is_some()`, `BTreeMap<u64, ()>::contains_key`, `if let`, a
   helper with `?`, `then_some().ok_or()?`: no change.
2. In the asset-id conversion, #115 puts the `add eax, 100000` block at the end of the function and shares
   `mov ecx, eax` with the id <= 9999 path. More than ten if/match/Option/closure/pdi-local forms and an
   upstream `#[inline]` helper crate were tried; none reproduces it. A cargo build (16 codegen units, with or
   without ThinLTO) gives the same two differences; fat LTO is worse.

## Reproduce

```sh
python3 research/work-items/RE-007-i3920-dexreg-elig-check-partial/compare.py
(cd research/work-items/RE-007-i3920-dexreg-elig-check-partial && sha256sum -c MANIFEST.sha256)
```

Requires rustc 1.95.0 (`rustc +1.95.0`) and GNU binutils objdump/nm. `offline.log` is the raw output.
