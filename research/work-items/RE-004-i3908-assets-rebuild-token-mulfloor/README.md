# RE-004 #3908: token multiply/floor overflow fallback

- Component: assets; existing `src/node115-assets`, MIT.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `b659f4b9efc79b7f76fd80ae79360d08b696bdea`, assigned coordinator/w10
  snapshot, clean before branching. No fetch, target execution or networking.
- Status: complete compiler-adapter comparison and integrated arithmetic;
  not complete component identity. No gates or registry changes.

## New result and overlap

`SpotMeta::token_mul_floor` recovers the missing operation at ELF VA
`[0x434f660,0x434f789)`. The earlier `risk-asset-decimal-scale-115` packet
established its arithmetic; that evidence is retained unchanged. The
`RE-004-i3908-spot-meta-and-px-diff` harness still substitutes an opaque
`Some(qty)` boundary for this callee. No comparison for this start address
appears in the assigned byte-window registry. This packet supplies the actual
owned kernel, a complete 297-byte compiler comparison, and tests of the
integrated API. It does not count old semantic evidence as newly discovered.
The component catalogue explicitly owns `src/node115-assets`; the seed catalogue
has no inferred address seeds and directs analysis to authenticated FDEs.

The initial u64 multiplication is divided by the decimal scale if it fits.
Only on overflow does the function first divide the **first operand**, then
multiply by the second. A second overflow returns failure. This differs from
both wide multiply/divide and the quote-pair helper at `0x3c201e0`, which can
choose the other operand. For `a=9223372036854775809`, `b=3`, scale 10, this
function returns `2767011611056432740`; wide arithmetic gives
`2767011611056432742`. Successful zero is distinct from failure.

Token index zero bypasses all metadata reads and uses divisor one, even when
the token vector is empty. Other indices validate metadata before arithmetic,
including zero inputs. The scale is `10^(wei_decimals - sz_decimals)` of the
same token; differences 0..19 succeed, subtraction underflow and larger
powers fail. No pair or base/quote relation is involved.

## Static evidence

`replay.py` authenticates the complete target and reads the actual `.eh_frame`
FDE. The 297-byte body hash is
`1eec3bfa5c1768fb17ea8c340eb64e771d5c4173e63db689671674beebfe4a19`.
All 90 instructions decode and all 19 jump targets land at internal instruction
boundaries. `offline.log` retains complete compact body hex and CFG edges.
The direct-call scan validates ten call instructions against enclosing FDEs,
including `0x3c49326` within `[0x3c49220,0x3c49351)`. It does not enumerate
indirect callers or recover those callers.

Observed input ABI: RDI amount, RSI token index, RDX multiplier, RCX metadata.
Metadata vector pointer/length are +0x20/+0x28; token stride 0x158,
size/wei bytes +0x48/+0x49. Return RAX is 0/1; RDX is the result, retaining
the low product on failure. The safe integrated API maps that to `Option<u64>`
and native panics to existing `MetaError` variants. Opaque adapter padding
is not a reconstruction of the complete metadata record.

## Compiler comparison and references

Two unmodified rustc 1.95.0 objects are identical. All **281/281 bytes outside
relocations** equal the target, **283/297 raw bytes** equal. Four four-byte
operands are qualified individually: offsets 0xe5/0x108 are R_X86_64_PC32
Location references; 0xeb/0x10e are R_X86_64_GOTPCREL calls, all addends -4.
Compiler zero placeholders and symbol roles are checked, and each target
operand must resolve to its expected address. No arbitrary normalization,
byte transplantation, truncated extent, or target execution is used.

The two Location records at `0x6476a48` and `0x64768d8` resolve via
R_X86_64_RELATIVE to `l1/src/spot_meta.rs`, 1206:57 and 119:33. The shared
call slot `0x64df830` resolves to `[0x1680c10,0x1680c29)`, whose body hash
is pinned. The compiler symbol identifies `Option::unwrap_failed`.
Location contents/path, relocation addends and callee digest are checked
separately. Authored Location filenames/line numbers differ intentionally;
original panic internals and exception metadata are not claimed identical.
The successful arithmetic uses no external helper or data table.

Initial compiler trials retained as negative observations: returning a bool
rather than a u64 status produced 287 bytes, and a closure-based decimal
calculation with u64 status produced 302 bytes (different last overflow-test
ordering). The final `Option<NonZeroU64>` factor method preserves the checked
power dependency and produces the full 297-byte body without compiler-byte edits.

## Reproduce

From repository root, no required arguments:

```sh
P=research/work-items/RE-004-i3908-assets-rebuild-token-mulfloor
python3 -B "$P/replay.py" > work/token-mulfloor-replay.log
cmp "$P/offline.log" work/token-mulfloor-replay.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
cargo test --offline --locked -j 2 --manifest-path src/node115-assets/Cargo.toml
make doctor verify
make reproduce
git diff --check
```

Requires installed rustc 1.95.0, Cargo, Capstone 5.0.7 and pyelftools 0.33. Replay
reuses the MIT comparison scaffolding of `assets-rebuild-scaled-product`, with
new extents, reference checks, oracle, corpus modes and driver. It writes only
ignored `work/` files and compiles with edition 2024, opt-level 3, overflow
checks enabled, one codegen unit, no LTO. Cargo builds offline/locked with
at most two jobs. Only authored Rust is executed.

The 75,094-case corpus includes every decimal-byte pair, every representable
power with neighboring operands, u32/u64 boundaries, deterministic random
operands, missing/huge token indices, and token-zero bypass with empty metadata.
An independent Python wide-integer oracle expresses early truncation as a loss
of remainder. Every non-panicking metadata case also compares the compiled
native-layout adapter with the actual linked assets crate. All three arithmetic
paths (initial fit, fallback fit, fallback overflow) occur; the failed adapter's
low result word is checked separately. Corruption controls reject 594
single-byte low-bit changes across both complete bodies, shifted extent,
wrong compiler callee symbol, three redirected RELATIVE addends and changed
panic line. Corpus controls distinguish wide-then-divide (5,577 cases),
always-divide-first (1,330), and divide-second (6,057).

## Results and limitations

Focused replay, assets Cargo tests, `make reproduce`, and diff checks passed.
`make doctor verify` failed in packet verification on the pre-existing
`src/clearinghouse/src/margin_tiers.rs` digest mismatch; see `checks.txt`.
No failure was bypassed, and no unrelated source or evidence was changed.
Full-suite/catalogue checking remains assigned to the coordinator.

This proves the bounded adapter's instruction shape and arithmetic reference
roles, not the integrated logical API's ABI, original source names, panic
payloads, metadata producers, complete helper closure, or whole-node identity.
Corpus agreement is not exhaustive behavioral equivalence. A concrete next
step is replacing the caller's opaque `scale_with_token_param` research stub
with this recovered body and checking its error propagation at `0x3c49220`.
