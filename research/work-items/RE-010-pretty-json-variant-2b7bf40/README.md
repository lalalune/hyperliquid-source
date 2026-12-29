# RE-010 — Pretty JSON struct-variant prologue at `0x2b7bf40`

**0/694 differing bytes** on Linux x86-64 node #115 after placing 11 ELF RELA
fields (7 `PLT32`, 2 `GOTPCREL`, 1 `PC32`, plus the static `Location`
`R_X86_64_64` string pointer). The raw rustc function differs in 44 bytes (all
11 four-byte relocation slots). The [offline log](offline.log) records 12
passing Rust unit tests and two rejected one-byte corruptions.

Base commit `bdf0209e0c6575b86b7744231799e5ca62c6ec45`. The FDE at
`.eh_frame+0xd83b8` covers `[0x2b7bf40, 0x2b7c1f6)` (694 bytes). The CIE uses
`zR`, the FDE has no LSDA, and the compiled object has matching CIE/FDE unwind
instructions with no `.gcc_except_table` in the target codegen unit.

Only [`target::begin`](src/main.rs) is claimed byte-exact. Struct and symbol
names are inferred; `writer::escape` is a behavioral stand-in for the external
string-escape callee (`0x25bf330`). The [tests](src/tests.rs) use a
[recording fixture](tests/fixtures.rs) to check exact buffer mutations,
capacity-growth edges, overflow panics, and unwind ordering.

## Behavior and evidence

1. `RDI` is the out-pointer for the 16-byte `Compound` result, `RSI` points to
   `Serializer { buf, indent, depth, has_value }`, and `RDX` points to a 4-byte
   variant key (`&[u8; 4]`).
2. Checks `depth == usize::MAX` before incrementing; on overflow it branches to
   the cold tail loading the static `Location` at `0x644f200`
   (`serde_json/src/ser.rs:2022:9`) and invoking `panic_const_add_overflow` via
   GOT slot `0x64df520`.
3. Increments `depth`, clears `has_value`, writes `'{'` and `'\n'`, loops
   `depth` times copying `indent` into `buf` (via `memcpy@GOT` `0x64df508`),
   writes `'"'`, calls the out-of-line string-escape helper (`0x25bf330`) with
   the 4-byte key, writes `'"'`, `": "`, increments `depth` again (with the
   same overflow guard), clears `has_value`, writes the inner `'{'`, and
   initializes `Compound { tag: 0, state: 1, ser }`.
4. Each `Vec::reserve` cold growth path calls `RawVecInner::reserve_for_push`
   at `0x231e050` (7 call sites).

## Verification summary

| Artifact | SHA-256 |
|---|---|
| Node #115 (`hl-node`) | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Target window `[0x2b7bf40, 0x2b7c1f6)` | `fe40ea09f25b4bd3bca09ff8e0143b24f7b57d04f813cd51f68fb39c4940be94` |
| Raw rustc `.text.begin` | `c1c0d05ae7d962ff8cf8acaed44ebb62562bafdad530cdc4a6e4f350f31c28b1` |
| Placed `.text.begin` (0/694 diff) | `fe40ea09f25b4bd3bca09ff8e0143b24f7b57d04f813cd51f68fb39c4940be94` |

## Reproduction

Uses plain `rustc 1.95.0 (59807616e 2026-04-14)` (`--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16`, no `layout.py`, no inline asm, no custom LLVM flags):

```sh
python3 replay.py verify /tmp/neon_758_hl/hl-node
```
