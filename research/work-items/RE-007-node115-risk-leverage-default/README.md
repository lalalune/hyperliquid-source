# RE-007: node 115 0x448b970 leverage-default check, complete body

Target: Linux x86-64 node 115 (`a6e2897c...5301`), FDE `0x448b970..0x448b9cd` (93 B), two direct callers
in `0x454f450` (both loops of a `VecDeque` retain over 72-byte `(u64, entry)` elements; not registered).
Clean-room source: `src/node115-risk-leverage-default` (MIT). The window is registered as
relocation-qualified, with the call operand as its only relocation field.

Run `python3 research/work-items/RE-007-node115-risk-leverage-default/verify.py` (offline check) or
`--rebuild` (cargo/rustc 1.95.0, rebuild twice, require identical files). Raw output: `offline.log`.

## Observations (target bytes)

- Returns false unless the u64 fields at +0x30 and +0x10 of the entry are both zero.
- Then loads the 16-byte value at +0 (u32 tag, u32 leverage, u64) and calls `0x420adb0` (perp default
  leverage, registered in the assets lane) with an sret buffer, the asset (third argument) and the
  metadata pointer (fourth argument). The second argument, a pointer to a 20-byte copy that each caller
  makes per element, is not read.
- Result: tags equal, leverage equal, and for tag 1 also the u64 equal (derived `PartialEq` shape on a
  two-variant enum whose second variant carries the u64).

## Inferences

- The 16-byte value is `enum { Cross { leverage: u32 }, Isolated { leverage: u32, raw_usd: i64 } }`
  (rustc widens the tag to u32); variant and field names are guesses.
- The unused 20-byte argument is a user address taken by value; the function keeps it because it is
  not dead-argument eliminated (the harness calls it through a function pointer as well).
- The callers implement `retain` that drops entries at their default.

## Result

`offline.log`: the rebuild has the 93 bytes of the target. 89 bytes agree and the other 4 are the operand of
the one call. Two spellings decide the layout:

- The zero test is `(a | b) != 0`: one compare, so LLVM treats the early `false` return as likely.
- The comparison is reached through a closure, so that LLVM and not the MIR inliner inlines the derived
  `PartialEq`. Written directly (`cur == default_leverage(..)`), the variant test becomes `test` and `not`
  and the body has 92 bytes. An opaque callee result does not change this. Ten spellings were compiled:
  closure, `fn` pointer and `PartialEq::eq` as `fn` pointer match; direct `==`, `!=`, array, tuple,
  `Option`, newtype and `contains` do not.

The closure is an inference from the code: the real source may have another function boundary there.
