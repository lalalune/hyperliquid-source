# RE-005: `<[u64; 4] as Decode>::decode` limit-branch residual (node #115)

- Component ID: `serialization` (`z_forks/bincode-fork`), identity gate (open).
- Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference: crates.io `bincode` 2.0.1 (MIT), read for line/structure comparison only; not vendored.
- Claim status: observation + inference; **partial, no gate requested**.
- Scope: the two serialization-owned FDEs excluded from byte claims in
  `RE-005-node115-bincode-fork-cross-cgu-identity`: `0x2cd7d90..0x2cd7fac` (540 B, CGU 1)
  and `0x5821540..0x582171f` (479 B, CGU 2). Static analysis only; the target is never executed.

## Reproduce

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-005-node115-u64x4-decode-limit-branch/repro.py --self-test
# rebuild (rustc 1.95.0 (59807616e 2026-04-14), opt-level=3, overflow-checks, lto=thin, codegen-units=1):
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-005-node115-u64x4-decode-limit-branch/repro.py --self-test --rebuild
```

`--rebuild` compiles the fork primitives already used by the cross-CGU packet
(`BINCODE_FORK_LIB_RS`) plus `array_decode.rs` (upstream-shaped `collect_into_array`,
runtime-limit `unclaim_bytes_read`, `[T; N]::decode`) into a ThinLTO binary driven by
`signature_caller.rs` (`Signature { r: [u64; 4], s: [u64; 4], v: u8 }`, the shape of the
#115 callers `0x2cd7830`/`0x5821020`). The out-of-line `[T; N]::decode` is compared with
`0x5821540`; relocation fields (32-bit fields named by `.rela.text`) are masked.

## Evidence (observations)

1. Both target FDEs begin the limit check with `83 3e 01 75` (`cmp dword [rsi],1; jne`) at
   offset +20; every later per-element unclaim uses `49 83 3e 00 74` (`cmp qword [r14],0; je`).
2. The #115 panic Locations in these bodies are `z_forks/bincode-fork/src/de/impls.rs:499:20`
   and `src/de/decoder.rs:93:13`. In bincode 2.0.1 those exact coordinates are
   `result.unwrap()` in `impl Decode for [T; N]` and `self.bytes_read -= n` inside
   `unclaim_bytes_read`. The fork therefore keeps the 2.0.1 line layout for both files.
3. Upstream tests `C::LIMIT.is_some()` (a const); #115 reads a runtime tag at decoder `+0x0`
   and the limit at `+0x8`, with `bytes_read` at `+0x20`.

## Comparison results (raw, against 0x5821540, 479 B)

| unclaim condition | length | raw-equal | non-relocation diffs |
| --- | ---: | ---: | --- |
| `self.config.limit().is_some()` | 479 | 448/479 | `[20, 22, 23]`: rebuild `80 3e 00 74` (`cmp byte [rsi],0; je`) |
| `if let Some(_) = self.config.limit()` | 479 | 442/479 | `[125,128,129,192,195,196,255,258,259]`: the three later unclaims become `41 83 3e 01 75` |

Normalization mask: only relocation fields (32 bytes). No variant is byte-identical, so
**no bytes are claimed** and these FDEs stay outside the identity totals.

## Inference

The LLVM IR before `x86-isel` is the same in the matched `<u64 as Decode>::decode`
(`0x2cd7ac0`) and in the rebuilt `[T; N]::decode`: `trunc nuw i64 %tag to i1` feeding the
entry branch. In the rebuild, JumpThreading places the no-limit thread block before the limit
block, so instruction selection inverts the branch and emits the byte form. #115 kept the
non-inverted `cmp dword,1; jne` form while still using the `== 0` form for later unclaims.
This means the 3-byte residual is a block-order effect of the source/pass shape. It is not a
semantic difference: both builds implement the same claim/unclaim charging.

## Negative results (each rebuilt; none removes the residual without adding others)

- Upstream `unty::type_equal::<T, u8>()` fast path added to `[T; N]::decode`: no change.
- Claim/unclaim routed through a `Decoder` trait with `#[inline]`: no change (with the upstream
  `ok_or` claim body, length becomes 494 B).
- `#[inline]`/plain/`#[inline(always)]` on `claim_bytes_read`, `unclaim_bytes_read`, `limit()`:
  no change; `#[inline(never)]` on `limit()` gives 528 B.
- `!= None` behaves as `if let`; `!matches!(.., None)` and the field-level `limit.is_some()`
  behave as `is_some()`.
- A `match`-form claim: no change.
- Own `enum Limit { NoLimit, Bytes(usize) }`: the first check becomes `cmp dword,1; jne`, but the
  limit compare becomes a memory operand and the unclaims flip (476 B, 41/479 raw-equal).
- `codegen-units=16` and `256`: 482 B, with more diffs.

## Results and limitations

- Exact extent reproduced for 0x5821540 (479 B) with 3 non-relocation byte diffs. The 540 B
  CGU 1 copy (0x2cd7d90) shares the same first-check bytes; its ThinLTO tail-merge context was
  not rebuilt here.
- No gate requested. The serialization identity gate remains false.
- Next question: does an upstream-structured decoder (generic `C: Config` with a runtime
  `limit()` and a `context` field, `Decoder` trait with `reader()`), compiled as a separate
  crate the way the fork is, put the limit block first and give `cmp dword,1; jne` together with
  `cmp qword,0; je`?
