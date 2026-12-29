# RE-010 — Referral field dispatch at `0x2743b90`

**0/832 differing bytes** on Linux x86-64 node #115 after placing 2 text `PC32` relocations (plus 39 `.rodata` jump-table `PC32` entries and 1 `.eh_frame` `PC32` entry in memory).
The raw rustc function differs in 8 bytes. The adjacent `.rodata` jump tables at `0x5f4d14` (21 length slots, `1..=21`) and `0x5f4d68` (18 length-1 byte slots, `'b'..='s'`) match with **0/156 differing bytes**.
The [offline log](offline.log) records 8 passing Rust unit tests and two
rejected one-byte corruptions.

Base commit `bdf0209e0c6575b86b7744231799e5ca62c6ec45`. The FDE at `.eh_frame+0xaa888`
(`.eh_frame_hdr+0x38a1c`) covers `[0x2743b90, 0x2743ed0)` (832 bytes)
under the `zR` CIE with no LSDA. The object has matching CIE and FDE
instructions and no `.gcc_except_table` in the target codegen unit.

Only [`target_fn`](src/main.rs) and its jump table(s) are claimed byte-exact.
Rust enum/variant names and the opaque return alternative remain inferred.

## Behavior and evidence

- Accepts `input: &[u8]` (pointer in `RSI`, byte length in `RDX`) and writes the
  two-byte `Parsed(Field)` result `(tag=9, field_code)` to the output slot in `RDI`
  (copied to `RAX`).
- Checks unsigned `(len - 1) <= 20` (`len` in `1..=21`);
  lengths outside that range branch straight to `+0x325` returning `Parsed(Field::Ignore)` (`(9, 5)`).
- Length 1 dispatches through a second adjacent 18-entry PC-relative jump table (`'b'..='s'`) at `0x5f4d68` for single-byte aliases (`b`, `c`, `n`, `s`), and length 21 splits on `'o'` (`override_n_per_bucket`) vs `'n'` (`n_remaining_in_bucket`) sharing the final `'t'` check.

| Code | Inferred variant | Accepted key(s) | Result bytes `(+0, +1)` |
| --- | --- | --- | --- |
| 0 | `Code` | `code`, `c` | `(9, 0)` |
| 1 | `NRemainingInBucket` | `n_remaining_in_bucket`, `n` | `(9, 1)` |
| 2 | `ReferralStates` | `referral_states`, `s` | `(9, 2)` |
| 3 | `Bucket` | `bucket`, `b` | `(9, 3)` |
| 4 | `OverrideNPerBucket` | `n_per_bucket`, `override_n_per_bucket` | `(9, 4)` |
| 5 | `Ignore` | default / mismatch (`+0x325`) | `(9, 5)` |

Total: 10 accepted field/alias names across 5 variants plus default `Ignore`.

## Verification summary

| Artifact | SHA-256 |
| --- | --- |
| Node #115 (`hl-node`) | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Target window `[0x2743b90, 0x2743ed0)` | `28036ae8c817e40afd8e3cd780b81b2387d0e0052b65d724095cddafb2eaa5e4` |
| Raw rustc `.text.target_fn` | `6fb1ee2afb5808cbe1bf28da77a30b45b1a06df73f68a2b4247382b79502b5f8` |
| Placed `.text.target_fn` (0/832 diff) | `28036ae8c817e40afd8e3cd780b81b2387d0e0052b65d724095cddafb2eaa5e4` |
| Jump tables `0x5f4d14` + `0x5f4d68` (0/156 diff) | `579919ce5f54cf9151b7e6b3df25a6e8b7911dfc6581a515fd983c8d24347bc9` |

## Offline reproduction

Uses plain `rustc 1.95.0 (59807616e 2026-04-14)` (`--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16`,
no `layout.py`, no inline asm, no custom LLVM flags):

```sh
sha256sum -c MANIFEST.sha256
python3 replay.py verify /tmp/neon_758_hl/hl-node
```
