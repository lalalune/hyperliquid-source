# RE-010 #3914: byte identity of the node #115 nonce admission wrapper `0x4228310`

Component `l1-shared` (issue #3914, gate `identity`). Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The binary is never executed.

## Result

`probe/` (a bin crate plus a path-dependency crate `addrs`), built by `cargo +1.95.0 build --offline --locked --release`
with `lto = false`, 16 codegen units and overflow checks against the repository copy of chrono 0.4.38, produces a
616-byte `admit` equal to the complete FDE `0x4228310..0x4228578` in all 576 non-relocation bytes. Two builds are
byte-identical. Window `node115-i3914-l1-shared-nonce-admit-4228310`. The 40 masked bytes are ten fields, each
checked on both sides by `verify.py`:

| Offset | Kind | Target | Probe |
| --- | --- | --- | --- |
| +0x2a, +0x3e | GOTPCRELX `call [rip]` | slots `0x64e5ae8`, `0x64e6a80` (RELATIVE to the address-set tests `0x421a520` / `0x421a3c0`) | GOT slots of `addrs::in_set_a`, `addrs::in_set_b` |
| +0x54 .. +0xae | six PC32 `pcmpeqb` loads | 16 + 4 bytes of each of three 20-byte addresses in `.rodata` | the same bytes of the probe constants `A1`, `A2`, `A3` |
| +0xfb | PLT32 call | admission check `0x4228080` | probe `nonce_check` |
| +0x122 | PLT32 call | ring insertion `0x454b8c0` | `VecDeque::insert_mut` |

## Observations

- Arguments: return slot, ring, clock (12 bytes), 20-byte address, nonce, pending container. The window flag is true
  when either cross-crate address-set test returns true or the address equals one of three inline constants.
- The check is called with a context built on the stack; on `Ok(Some(pos))` the nonce is inserted at `pos`; the ring
  is then trimmed from the front to 400 or 100 entries (unrolled `pop_front` loop); `Ok(())` is tag `0x1a2`.
- An error is copied out as a 112-byte record (bytes 2..8 and 8..112 copied separately).
- The wrapper returns the record pointer in `rax` (it is reached only through the function-pointer slot `0x64e7ef0`).

## Inferences (needed for byte equality)

- The error enum is 112 bytes with 16-byte alignment (a `u128` field; a 13-word variant gives a 16-byte smaller frame)
  and has a field inside bytes 2..8 (probe: `V0([u8; 6])`, `V1([u128; 6])`).
- The context struct is declared `now, flag_a, nonce, pending, flag_b` (layout is unchanged by the field reordering;
  the store order follows the declaration). The nonce check stays byte-identical with this declaration.
- The two address-set tests live in another crate without cross-crate LTO (GOT calls); `lto = false` reproduces both
  this wrapper and the check, so the original profile may be thin-local rather than thin LTO.

## Unknowns

- The bodies of the address-set tests (the probe uses placeholder sets; only the call boundary is compared), the real
  type names, and the error enum fields.

## Reproduce

```
python3 research/work-items/RE-010-node115-nonce-admit-wrapper-identity/verify.py
```

`--write` regenerates `records.json` and `body.bin`; without it the run fails on drift. `offline.log` is one run.

## Second linked probe layout

On an offline +1.95.0 rebuild the old replay failed on `records.json`.
[layout.log](layout.log) gives the signed little-endian i32s from both
probe bodies and node #115. For six literal loads and two GOT calls, the new
probe displacement is exactly 16 less than the archived value. Both direct
calls keep their displacements. All 576 bytes outside these ten fields agree.
The archived body has 579 raw-equal bytes and the second has 580. The source of the layout shift remains open.

Run `python3 -B research/work-items/RE-010-node115-nonce-admit-wrapper-identity/verify.py` from the root.
Both builds must agree before the comparison. Normal replay checks the
probe destinations, accepts only the two measured body hashes and requires
the exact field deltas and report digest for the second layout. It repeats
the comparison and all 15 original controls on the archived candidate.
The registered `body.bin`, `records.json`, target and masks are unchanged.
No captured execution or new coverage.
