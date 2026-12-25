# RE-001 #17906 · WireQty writer and unwrap method selection

Assets/foundation, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 88f10beda88d20f672d70117a7367f12548c2fb6. The existing text match
excluded seven data displacements. Follow three of those references from
the linked caller to six method bodies. Static ELF reads only.

## Reproduce

From the root, build both locked offline RE-004 harnesses exactly as in
../i17906-unwind-routing/README.md (same unchanged harness, rustc 1.95.0,
Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33). Then run

```bash
d=research/work-items/RE-001-node115-wire-qty-normal-form/i17906-vtable-edges
python3 "$d/edges.py" > work/i17906/edges.txt && diff -u "$d/raw.txt" work/i17906/edges.txt
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Observations

The complete 915-byte FDE at 0x41c57f0 selects these tables via RIP-relative
LEAs. Each slot is an R_X86_64_RELATIVE addend. All addresses are ELF VAs.
The two linked builds give the same counts independently. Method names
are inferred from linked symbols at corresponding slots.

| LEA | Slot | Destination | Inferred role | Raw equal / FDE bytes |
|---|---|---|---|---|
| 0x41c5ad5 | 0x64820f8 | 0x41c6fd0 | String drop | 17/21 |
| same | 0x6482110 | 0x41259e0 | write_str | 100/108 |
| same | 0x6482118 | 0x41258d0 | write_char | 266/270 |
| same | 0x6482120 | 0x44dcd70 | write_fmt | 11/19 |
| 0x41c5b1c | 0x6482278 | 0x41258b0 | fmt::Error Debug | 21/25 |
| 0x41c5b43 | 0x6482298 | 0x4125780 | TryFromIntError Debug | 263/293 |

The writer has size 24 and alignment 8. Both error tables have size zero
and alignment one, so layout alone cannot distinguish them. The first
RIP data references in their methods give Error at 0x7c65da and
TryFromIntError at 0x7c65cb respectively. This supports a conversion
failure on the sign-bit path and a distinct formatting error on AL != 0.
It does not recover the original input type or prove a business rule.

## Comparison and limits

raw.txt contains complete method bytes, FDE locations, raw table bytes,
symbols and difference positions. All 112 table bytes agree before
relocation. The six method bodies have 678/736 equal bytes raw and
676/676 equal outside 15 four-byte fields. The mask covers RIP memory
displacements and external E8/E9 relative operands only. All fields
are located independently on both sides. Swapping error records or
flipping the first drop opcode fails comparison. Inner helper destinations
and remaining literals are unresolved. No runtime dispatch claim.

Keep these as contextual edges only. Existing registered bodies may have
other equivalent labels, including 0x41258b0. No new window or gate.
Next resolve the shared reserve call from write_str and write_char.
