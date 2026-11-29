# RE-007: node #115 notional collector's first consumer

- Component ID: `risk` (`RE-007`)
- Target release and full SHA-256: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: `2da45cb0a761cff6b478e40421699857d87a94df` / none
- Claim status: observations below are byte-backed; collection/type labels are inferences and called out separately
- Scope included and excluded: the immediate call from `0x4474a92` into `0x3cc5d00`, the consumer's bounded row-ordering dispatch, and the selected helper targets. Excludes the collector's already documented iterator/debit semantics, the large-path comparator closure at `0x3e7c1d0`, duplicate-key policy, allocation/unwind behavior, and the downstream risk operation that eventually consumes the result.

This follows the explicit remaining boundary in [the notional-collector packet](../RE-007-node115-notional-collector/README.md): its returned vector is passed to `0x3cc5d00`, whose consumer behavior was outside that packet. It does not repeat the collector arithmetic or claim that every input row becomes a credited balance.

## Reproduce

From the repository root, with GNU binutils and Python 3 / Capstone 5.0.7:

```sh
python3 research/work-items/RE-007-node115-notional-consumer/verify.py --target artifacts/node/115/hl-node
objdump -d --start-address=0x4474a82 --stop-address=0x4474aa7 artifacts/node/115/hl-node
objdump -d --start-address=0x3cc5d00 --stop-address=0x3cc5ee1 artifacts/node/115/hl-node
objdump -d --start-address=0x436d240 --stop-address=0x436d2f2 artifacts/node/115/hl-node
objdump -d --start-address=0x36f3280 --stop-address=0x36f3394 artifacts/node/115/hl-node
readelf --debug-dump=frames artifacts/node/115/hl-node
readelf -rW artifacts/node/115/hl-node
```

The verifier only reads the ELF, authenticates its digest and `.eh_frame` ranges, decodes selected instructions, checks exact indirect-slot relocations and rejects byte/relocation corruptions. It does not execute or emulate the captured binary.

## Evidence

Addresses below are original ELF virtual addresses. The caller FDE is `0x4473d10..0x44770e5`; the consumer is the separate FDE `0x3cc5d00..0x3cc5ee1`. Both are validated from `.eh_frame`, not inferred from a symbol label. The ELF's nearest dynamic-symbol annotation at these addresses is not used as a source-level function name.

At `0x4474a92`, the caller invokes the already documented producer `0x3db8470`, with destination `rsp+0x340` and input descriptor `rsp+0x50`. At `0x4474a97..0x4474aa2`, it sets `rdi = rsp+0x110`, `rsi = rbx` (the producer's output descriptor), then directly calls `0x3cc5d00`. This establishes the collector-to-consumer handoff at this caller.

Inside the consumer, `rsi+0x08` is read as a pointer and `rsi+0x10` as a count. The selected helper paths treat each element as 32 bytes (`index << 5`):

| Count/path | Observed operation | Evidence / limit |
|---|---|---|
| 0–1 | Bypasses the two-or-more-row ordering path | `cmp r12,2` at `0x3cc5d23`; downstream ownership is not established here |
| 2–20 | Calls `0x436d240` | Consumer threshold at `0x3cc5d6d`; helper's insertion loop compares the first qword of adjacent 32-byte rows using unsigned branches and shifts whole 32-byte rows. This establishes ascending unsigned-key ordering for this helper path. |
| 21+ | Calls the target reached through slot `0x64e9288` | The slot's `R_X86_64_RELATIVE` addend resolves to `0x36f3280`. That helper scales row positions by 32 and calls `0x3e7c1d0`; its comparator closure and complete ordering semantics remain open. |
| after ordering/key scan, `rcx > 64` | Calls `0x3892060` | `cmp rcx,0x40` at `0x3cc5e4c`; the larger-count branch calls `0x3892060`. Since `rcx` follows an intervening key scan, this is not asserted to equal the input row count. The helper requests a `0x170`-byte allocation on its one-row path and calls `0x3544bd0`; this packet does not assign a source type to the resulting object. |

The threshold comparisons are unsigned machine comparisons over the corresponding stored values. In particular, `rcx` at the 64 comparison follows a scan that branches on equal row keys, so the comparison is not reported as an input-length limit. These are dispatch facts, not limits on the number of positions the collector itself can return. The selected checks also confirm the `0x64e9288` and `0x64e9498` relocation targets; no symbol name is used to label either target.

## Results and limitations

The packet establishes that this caller hands the collector's descriptor to a distinct 32-byte-row consumer, that small inputs use an unsigned first-qword insertion ordering path, and that larger inputs select two additional helper paths at counts 21 and 65. This is a partial result for the `risk` component; it requests no component gate and does not establish the operation's financial effect.

Still unknown: the source-level type and purpose of the consumer, the large-path comparator's exact equivalence to the small path, treatment of equal keys, whether output rows are dropped or merged, the final structure's ownership contract, and the downstream consumer's effect on account state. The next bounded question is to resolve the comparator and duplicate-key behavior on the 21+ path before following the returned object into its caller.
