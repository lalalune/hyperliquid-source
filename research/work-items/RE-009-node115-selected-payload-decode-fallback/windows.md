# Exact native inspection windows

Target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are linked ELF virtual addresses. The target was read with `objdump -d`; it was not executed.
FDE extents were independently parsed from `.eh_frame` by `verify.py`.

| Inferred role | Exact FDE extent | Focused instruction windows |
|---|---|---|
| RMP decoder | `0x1b44f30..0x1b463a7` | entry `0x1b44f30..0x1b44f80` |
| payload reader | `0x26a3610..0x26a392c` | `0x26a3860..0x26a3910` |
| caller/loader | `0x2cc1120..0x2cc971b` | `0x2cc1210..0x2cc12a0`, `0x2cc1430..0x2cc14b0`, `0x2cc15b0..0x2cc16c0`, `0x2cc1930..0x2cc19c0` |
| metadata version checker | `0x595aff0..0x595b1a0` | `0x595b0d0..0x595b120` |
| snapshot version guard | `0x15a20a0..0x15a37fe` | `0x15a20f0..0x15a2240` |

## Decode error to tag 3

```text
0x26a38aa  call 0x1b44f30
0x26a38af  cmp byte ptr [rsp + 0x68], 9
0x26a38b4  jne 0x26a38c8
0x26a38e6  call 0x26a4020

0x2cc1232  call qword ptr [rip + 0x381f718]  # slot 0x64e0950
0x2cc1238  test al, al
0x2cc123a  je 0x2cc1261
0x2cc1249  call 0x26a3610
0x2cc1251  test al, 1
0x2cc1253  je 0x2cc15ba
0x2cc1279  movabs rax, 0x8000000000000000
0x2cc1283  lea rbp, [rax + 3]
0x2cc129c  mov qword ptr [r15 + 0x18], rbp
```

An odd reader status drops the reader error object before joining `0x2cc1261`. A failed regular-file predicate
joins the same address directly. The `0x26a38b4` non-9 decoder arm reaches `0x26a38e6`; the reader then returns
an error status to this caller. These are local control-flow observations, not a claim about every possible
panic, allocation failure, or process-abort path.

## Classifier arm

```text
0x2cc145b  mov rax, qword ptr [rdx + 0x18]
0x2cc146c  xor rcx, rsi                      # rsi = 0x8000000000000000
0x2cc1477  cmovs rax, rcx
0x2cc147b  lea rcx, [rax - 2]
0x2cc147f  cmp rcx, 2
0x2cc1483  jae 0x2cc151a
0x2cc1489  ...                               # tag-3 arm
```

For `0x8000000000000003`, `cmovs` selects 3, `3 - 2 = 1`, and unsigned `1 < 2` falls through to `0x2cc1489`.

## Intermediate sentinel join

```text
0x2cc15de  call 0x25d3f20
0x2cc15eb  movabs rax, 0x8000000000000000
0x2cc15f5  cmp rbp, rax
0x2cc15f8  jne 0x2cc195d
0x2cc1644  jmp 0x2cc1279
```

The equality arm performs intervening cleanup at `0x2cc15fe..0x2cc163e` before the jump. Thus both the native
read/decode error path and this sentinel path converge on the same tag-3 construction.

## Separate version checks (not linked to the local path)

```text
0x595b108  cmp rbx, rax
0x595b10b  jne 0x595b112

0x15a2219  cmp qword ptr [r15 + 0x10], rax
0x15a221d  ja 0x15a3499
```

The verifier finds no direct call from `rmp_decoder`, `reader`, or `caller_loader` to either version-check FDE
start. This is intentionally not represented as a whole-binary xref result. Unsupported-version behavior after
selection remains unresolved.
