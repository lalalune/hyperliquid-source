# RE-001-node115-instruction-form-census

Which instructions, prefix combinations and unusual encodings occur in the code of node #115 (SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`). The scripts under `tools/` and in the packets carry many small
decoders and emulators, each written for a few functions of this one binary. This packet says which forms any of them can meet.

`census.py` decodes every executable byte once in a straight line (capstone 5.0): the 135,313 function extents of `.eh_frame`
(82,661,417 B) and the gaps between them (995,484 B of padding and 67,535 B of code without unwind records, mostly hash assembly and the
PLT). It compares the result with `census.json`; `--write` writes that file.

## Result

18,839,803 instructions with 344 different names, `lock` and `rep` included.

| Form | Occurrences |
| --- | --- |
| F2 and F3 on one instruction | 0 |
| 66 on a near branch, with or without REX.W | 0 |
| 66 together with F2 or F3 | 0 |
| LOCK without a lockable memory destination | 0 |
| 67 (address size) | 0 |
| longer than 15 bytes | 0 (the longest has 15) |
| the same legacy prefix twice, padding aside | 18, all `66 66 66 64 48 8b 04 25`, the linker's thread-pointer load |
| REX.B (`49`, `4d`) or its VEX and EVEX counterparts on a rip-relative operand | 0 |
| `90` with REX.B, an exchange with r8 | 0 |
| an MMX register, for example `0f 6f`, `0f 7f`, `0f 74`, `0f db`, `0f ef` or `0f d7` without 66 | 0 |
| LEA with a register as its source (does not decode) | 0 |
| a displacement of four bytes that would fit in one, padding aside | 39: 31 thread-local accesses, whose displacement the linker filled in, five AVX-512 moves, three decoded constants |
| SHLD or SHRD by a constant of 32 to 63 | 513, for example 302 times `shrd` by 52 |
| AVX-512 with a mask register | 24: `vmovdqa32`, `vmovdqu32`, `vpaddd`, `vpblendmd` |

- A decoder that mishandles one of the forms with 0 occurrences cannot change a result about this node.
- SHLD and SHRD take six bits of the count with a 64-bit operand (Intel SDM, volume 2, SHLD). Taking five would misread the 513 above.
- The last instruction of `.text` is a jump to the PLT (`0x63f09fb`), so no scan for calls can miss one that ends with the section.
- `names` and `masked` in `census.json` count every instruction, so they also answer whether an instruction occurs at all.

## Limits

- Straight-line decoding. The assembly blob at `0x633a4d2` starts with constants; four of their bytes do not decode and a few decode as
  instructions (the single `cs`, `gs` and `ss` prefixes come from there).
- An instruction that occurs in the node need not occur in the functions a given script reads.
