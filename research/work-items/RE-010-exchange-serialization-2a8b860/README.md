# RE-010 — Exchange serialization at `0x2a8b860`

**0/849 differing bytes** on Linux x86-64 node #115 after placing 30 ELF
RELA fields. The raw rustc function differs in 108 bytes. The
[offline log](offline.log) records 12 passing Rust tests and two rejected
one-byte corruptions.

Base commit `bdf0209e0c6575b86b7744231799e5ca62c6ec45`. The FDE at
`.eh_frame+0xd46d4` covers `[0x2a8b860, 0x2a8bbb1)`, including the error
path after the return instruction. The CIE uses `zR` and the FDE has no
LSDA. The object has matching CIE and FDE instructions and no
`.gcc_except_table` in the target codegen unit.

Only [`serialize`](src/main.rs) is claimed byte-exact. Names, field
meanings and Rust types are inferred. Opaque byte spans model offsets.
The external callees are stand-ins. The [tests](src/tests.rs) use a
[recording writer](tests/fixtures.rs) to check the call sequence,
arguments and error propagation. The packet does not produce wire data.

## Behavior and evidence

1. RDI points to the 24-byte result, RSI to the exchange and RDX to the
   serializer. The flag at serializer +11 selects a 17-entry map when
   set and a 17-element array when clear. The header writers use
   MessagePack marker constants.
2. Reload the flag before each of the first five values. In named mode
   write its three-byte key first. The `cls` writer also receives
   `Clearinghouses` in both modes. Each of the remaining twelve calls
   delegates the key and value to a helper. The last, `aux`, takes
   only the serializer.
3. Stop at the first failure. Header and key writers signal success
   with tag 2. Their errors become a result with tag
   `0x8000000000000000` and two payload words. Value writers return a
   full result. Propagate any error, including a failure of `aux`.
   On success write tag `0x8000000000000004` to the caller's slot.

## RELA placement

Offsets point to four-byte displacement fields in `.text.serialize`.
All have addend −4. For PC32, `L` abbreviates the section prefix
`.rodata..Lanon.235cdd01b87af1e1de37f4746a88d82c.`.

| Offset | Kind | Symbol | Linked VA | Literal or exchange argument |
| --- | --- | --- | --- | --- |
| +0x030 | PLT32 | map | `0x25e7670` | |
| +0x063 | PLT32 | array | `0x25e7940` | |
| +0x07b | PC32 | L1 | `0x604fb8` | `ctx` |
| +0x088, +0x0c5, +0x112, +0x153, +0x194 | PLT32 | key | `0x25e8750` | |
| +0x0a0 | PLT32 | ctx | `0x276a2d0` | +0x000 |
| +0x0b8 | PC32 | L2 | `0x604fbb` | `cls` |
| +0x0dd | PC32 | L0 | `0x5f6d43` | `Clearinghouses` |
| +0x0ed | PLT32 | cls | `0x226cbc0` | +0x7c0 |
| +0x105 | PC32 | L3 | `0x604fbe` | `scl` |
| +0x12e | PLT32 | scl | `0x22e6790` | +0x080 |
| +0x146 | PC32 | L4 | `0x604fc1` | `ftr` |
| +0x16f | PLT32 | ftr | `0x28b7cf0` | +0x7d8 |
| +0x187 | PC32 | L5 | `0x604fc4` | `ust` |
| +0x1b0 | PLT32 | ust | `0x2253210` | +0x968 |
| +0x1cd | PLT32 | chn | `0x2b71080` | byte +0xb9a |
| +0x1e9 | PLT32 | pdl | `0x2b70c30` | low byte of 32-bit load at +0xb98 |
| +0x205 | PLT32 | ua_r | `0x2b70f50` | +0x9f8 (key `uaR`) |
| +0x221 | PLT32 | blp | `0x2b70d60` | +0x670 |
| +0x23d | PLT32 | qus | `0x2b70b00` | +0xb78 |
| +0x259 | PLT32 | ctr | `0x2b70aa0` | +0xa78 |
| +0x275 | PLT32 | uac | `0x2b70dc0` | +0x9b0 |
| +0x291 | PLT32 | vlt | `0x2b70e20` | +0xa18 |
| +0x2ae | PLT32 | hcm | `0x2b70b60` | byte +0xb99 |
| +0x2ca | PLT32 | pmu | `0x2b71140` | u64 +0xb90 |
| +0x2e5 | PLT32 | msc | `0x2b70a40` | +0xa38 |
| +0x2f6 | PLT32 | aux | `0x2b711e0` | |

The [verifier](compare.py) checks the symbol, all 20 callee FDE ranges,
each relocation, the call or LEA opcode and four raw zero bytes. For each
literal it checks the node's `.rodata` slice and the entire rustc literal
section. It independently decodes the linked destination and computes
the candidate displacement from `VA + addend - field_PC`. The separate
`.eh_frame` PC32 relocation at +0x20 targets `.text.serialize` with addend 0.

All 849 bytes are compared. Two independent copies each have one bit
flipped, at the final call opcode +0x2f5 or the literal displacement
+0x0dd. Each must fail at exactly that offset.

| Input | SHA-256 |
| --- | --- |
| Node #115 | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Raw rustc function | `6ff96d093c32df2b05e5922c4f28508220659c3cd9b3690d818e97f75f5b4295` |
| Target and placed | `d38a01ebb30a94656c68929468fde70ff5c2b273fa62919dcc557a46b3ad74d2` |

## Offline reproduction

Use Bash, Python 3.10+, GNU utilities and a system linker. [check.sh](check.sh)
pins `/tmp/neon_762b/rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustc`
at `1.95.0 (59807616e 2026-04-14)`. Both builds use `nice -n 15` and
`--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16`.
The node is read as data.

```sh
sha256sum -c MANIFEST.sha256
python3 replay.py verify /tmp/neon_758_hl/hl-node
```

[Replay](replay.py) checks the manifest, rebuilds in a temporary directory
and compares the complete deterministic transcript with `offline.log`.
To regenerate both files after a change, run
`python3 replay.py record /tmp/neon_758_hl/hl-node`.
