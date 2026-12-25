# RE-001 #3925 p01: vault withdrawal gate 0x44ab4a0 (matches outside relocation fields)

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses. MIT.
rustc 1.95.0 (59807616e 2026-04-14), opt-level 3, overflow checks, ThinLTO, 5 codegen units for the gate crate.

The compiled reconstruction of the withdrawal admission gate `[0x44ab4a0, 0x44abfaf)` (2,831 B, 622 instructions)
has the same length and the same bytes as #115 outside the ELF relocation fields of the rebuilt object:
2,552 of 2,831 bytes are raw-equal, the other 279 are the masked relocation fields, and `packet.py --verify`
rejects all 2,551 one-bit changes of the saved body. The 622 instructions are equal in sequence after masking
branch targets and RIP-relative operands. Every number below is in [offline.log](offline.log).

What the comparison does not cover:

- Relocation destinations are checked one by one by `packet.py`. The gate's own callees are stubs in
  `harness/base/src/lib.rs`; their rows say "function differs", which is expected and is not compared here
  (the real callees are registered by their own packets, see `callees.py`).
- Four `Location` records (`.data.rel.ro`) are Location records on both sides but name the harness file and line,
  not `l1/src/vault/mod.rs:618:93`, `623:71`, `l1/src/qtys/mod.rs:834:1` and `qtys/impl_ntl.rs:70:1`. They
  are reported as "location content differs".
- The `identity` gate for vaults is not flipped by this packet.

## Observations (target)

- Callers reach the gate through GOT slot `0x64e7bc0` (e.g. `0x2c407bf`, see RE-010-node115-vault-withdrawal).
  Arguments: `rdi` result, `rsi` vault, `rdx` depositor address, `rcx`/`r8` requested amount (tag, value),
  `r9` request time, stack: minimum remaining (tag, value) and the amount context.
- Result: the L1 error tag is a `u16` at +0; `Ok` uses niche tag `0x1a2` with a 32-byte payload at +8:
  close ratio (tag at +8, `f64` at +0x10), amount taken +0x18, ratio +0x20. Error tags in order of the checks:
  `0xa` equity not positive, `0xb` not a follower, `0xc` lockup not over, `0xe` ratio above the share or
  below 1e-8, `0x2a` remainder below 5,000,000, `0xd` above `max_withdrawable`, `0xf`/`0x10` leader
  slack and leader minimum (100,000,000), `0x11f` below the requested minimum remaining.
- The vault equity loop (`vault_amount` `0x44a9430` twice, direct calls; checked add reporting through
  `0x4524e40`) is the same as in batch 5 (`max_withdrawable`, `0x44abfb0`).
- The follower lookup uses the deque/B-tree map at vault +0x50 (binary search `0x45578e0`, inline B-tree search
  with `memcmp` held in `r13`). The lockup is the deposit time (+0x24 of the 0x30-byte follower) plus
  `duration_from_secs` of vault +0x78, through chrono 0.4.38 `checked_add_signed` (`0x162a9a0`,
  `0x16290d0`) with `NaiveDateTime::MAX` (`.rodata` `0x4679d0`) on overflow; it is skipped for
  relationship tag 1.
- The two ratio unwraps are `l1/src/vault/mod.rs:618:93` (amount not given) and `623:71` (amount given)
  (`.data.rel.ro` `0x648c158`, `0x648c170`).
- The lazily built static at `0x64f01c0` (Once state `0x64f01d8`) is forced without reading on the
  "not given" arm and on error `0xe`; the leader-slack error calls `0x1560a40` (returns the string held by
  that static) and ignores the result.
- `callees.py` lists all 18 call sites and resolves every GOT slot.

# # Reconstruction and what each device does

`harness/` has three crates: `base` (layout stand-ins, the deque/B-tree map, stubs for the callees reached
through GOT slots), `eq` (the gate, `vault_amount`, the equity loop, the unlock-time helper) and `bin`. Names of
types, fields and functions are inferred. The devices that the controls show to matter:

- The unlock time is computed by `lockup_h::unlock_time`, a non-`#[inline]` function in its own module, so that
  with several codegen units it is inlined only at ThinLTO. This keeps the #115 memory form of
  `checked_add_signed(..).unwrap_or(NaiveDateTime::MAX)` (per-field pointers to the local or to `.rodata`
  `0x4679d0`), the same device as RE-007-node115-dex-registry-time-gate.
- The requested amount and minimum remaining are three-variant enums (their tag word is compared with 1).
- The relationship tag is `repr(u64)`.
- In the "amount not given" arm the equity is converted before the ratio call.
- The lazily built static is forced without reading (`let _ = &*BUILD_MODE;`) before error `0xe` and on
  the "not given" arm; the leader-slack error calls `build_mode()` and drops the result.
- The callee stubs take `&user` and let it escape, so the gate copies the 20-byte address for them.

`variants.json` holds one-edit controls; `variants.sh` rebuilds each (raw output in the log):

| Control (one edit from the harness) | Rebuild B | Instructions | Equal of 622 |
| --- | --- | --- | --- |
| harness as committed | 2831 | 622 | 622 |
| amount as `Option<u64>` | 2830 | 622 | 620 |
| minimum remaining as `Option<i64>` | 2829 | 622 | 620 |
| relationship tag `repr(u32)` | 2831 | 622 | 574 |
| "not given" arm converts equity inside the call | 2766 | 607 | 486 |
| no static force before error `0xe` | 2780 | 605 | 518 |
| `#[inline]` on the unlock-time helper | 2818 | 621 | 547 |
| close condition without the `child` binding | 2831 | 622 | 622 |
| gate crate codegen-units 1 | 3334 | 741 | 464 |
| gate crate codegen-units 4 | 2831 | 622 | 622 |
| gate crate codegen-units 6 | 2815 | 621 | 612 |

The controls with 622 equal (no `child` binding, 4 codegen units) show that those choices are not determined
by this function. Codegen-units 1 and 6 and the inlinable helper do not reproduce it.

# # Replay from the repository root

```sh
p=research/work-items/RE-001-i3925-p01-withdraw-gate
bash $p/rebuild.sh "$(mktemp -d)"
python3 -B $p/eqcount.py --saved
python3 -B $p/packet.py --verify
python3 -B $p/callees.py
bash $p/variants.sh "$(mktemp -d)"
(cd $p && sha256sum -c MANIFEST.sha256)
```

`rebuild.sh` builds with `-Csave-temps` and rechecks the saved body; `variants.sh` runs eleven builds.
No captured binary was run.
