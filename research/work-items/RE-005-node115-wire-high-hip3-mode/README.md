# RE-005 · HIP-3 backstop mode visitor

Issue #3912, action-wire. Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are original ELF virtual addresses. Static analysis only.

## Which three-way enum?

The [reuse audit](../RE-005-node115-reuse-callee-audit/README.md)
withheld 0x546d410 because the earlier GovChoice build had a different
variant decoder. That label was ambiguous. Compiling the existing
`Hip3BackstopLiquidatorMode` from the independent Action decoder against
serde's buffered content with the rmp-serde error type reproduces both
the visitor and its 833-byte variant decoder.

The call at 0x546d425 selects 0x5686ba0. Two references at offsets
253 and 450 in that callee point to the three string slices at 0x64a9e20.
The verifier resolves each RELATIVE relocation and reads its stated length
from the table. These are one-byte strings in the order `e`, `x`, `d`.
The corresponding Rust variants are E, X and D in
`src/node115-alt-trading-action-deserialize/src/vote_global.rs`. This is
evidence for the wire identifier, with no inference about liquidation policy.

## Whole window

The only new first-party window is 0x546d410..0x546d5ff, exclusive end.
One relocation-qualified function, zero whole raw matches. The 495-byte
linked Rust symbol and target FDE have 451 equal raw bytes and 451/451
equal bytes outside the eleven four-byte operands. CFI and LSDA agree.
`bodies.bin` contains the unmodified linked Rust body. Each operand
is decoded from both ELFs. The source retains RELA, while the stripped
target uses instruction forms and resolved destinations.

| Offsets | Kind | Target and comparison |
| --- | --- | --- |
| 22 | PLT32 | 0x5686ba0 variant seed, 833 bytes and the three variant names |
| 34 | PC32 | 0x925a60 switch, case offsets 47, 215, 125 and 196 |
| 111, 185, 279 | PLT32 | 0x57aa810 buffered Content drop, 445 bytes |
| 325, 385, 445 | PC32 | 0x64ac270 Expected vtable, zero-size header and formatter |
| 345, 405, 465 | PLT32 | 0x57ae710 invalid_type, 154 bytes |

Each direct helper matches outside its own operands. In both ELFs the
vtable has no drop function, size zero, alignment one and a relocated
formatter. The target slot at +24 resolves to 0x5942730. Both 25-byte
formatters use PC32 at +14 and a four-byte length for the literal `unit`.
No helper window, full transitive closure or component gate is claimed.
The source is independent of the previously registered helper packets.

## Controls and replay

The `choice` feature compiles GovChoice with the same buffered reader.
Its 495-byte visitor also agrees outside the eleven operands. The variant
seed has 975 bytes, so the verifier rejects that build. Further controls
change an opcode, a call, both kinds of LEA target, a switch case, a
variant byte and the formatting literal in private views of both images.
The offline tests also check extent, field count and kind failures.

Use Linux x86-64, Python 3.12 with pyelftools 0.33, GCC 13 and Rust 1.95.0
(59807616e 2026-04-14). The [shared ELF reader](../RE-005-node115-wire-high-vote-drop/README.md)
stages workspace-relative Cargo inputs. Each pair of positive and negative
links starts from an empty Cargo home and output tree, repeated twice.
Both links use the same Rust 2021 release profile, ThinLTO, opt-level 3,
16 units, overflow checks and tikv-jemallocator 0.6.0 with stats and profiling.

```sh
p=research/work-items/RE-005-node115-wire-high-hip3-mode
python3 "$p/verify.py"
python3 -m unittest -v tests.test_wire_high_hip3_mode_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`records.json` retains raw offsets, hashes, masks, direct callee
comparisons, linked addresses, switch cases, slices and control results.
`offline.log` records the successful offline replay and test commands.
