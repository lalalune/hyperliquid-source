# RE-004 #3908: integrate the overflow-sensitive decimal product

- Component: assets, existing `src/node115-assets` crate; MIT.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `10da18c12` (earlier five-digit leaf work retained unchanged).
  Reviewed origin/main: `03277004f`; no overlap in the modified files.
  New upstream PDI changes were inspected but not merged into this checkout.
- Status: established arithmetic, newly integrated reusable Rust and boundary
  checks; complete native-layout adapter comparison, not full component identity.
  No gate, registry or additional byte-coverage credit requested.

## Gap closed

Batch 19 already reconstructed `0x3c201e0` in a standalone harness. Its source
and registered comparison were consulted, and remain unchanged. The owned
assets crate lacked this operation. This increment adapts that MIT arithmetic
into `src/node115-assets/src/scaled_product.rs` and adds
`SpotMeta::scaled_product(pair, a, b)`, with the crate's existing metadata/error
API. The independently authored replay links the actual crate and the same
kernel through a native-layout adapter; no detached duplicate arithmetic model
stands in for the shipped implementation. No unlicensed inferred source or
captured machine code is linked or executed.

The divisor is `10^(quote.wei_decimals - quote.sz_decimals)`. Only the quote
row is accessed, including for zero operands. The base row may be absent.
This differs from spot price precision, which uses the base size decimals.

When the product fits u64, divide it normally. Otherwise first divide `a` if
exactly divisible, then `b` if exactly divisible, otherwise truncate the larger
operand before multiplying by the smaller. A second overflow returns zero;
zero also represents a genuine zero result. For `a=9223372036854775809`, `b=3`
and divisor 10, the result is `2767011611056432740`, while widening the product
before division gives `2767011611056432742`. Replacing this helper with a wide
multiply/divide silently changes established rounding.

## Static evidence and comparison

ELF VA `[0x3c201e0,0x3c20385)`, file offset `0x3c1f1e0`, is a complete 421-byte
`.eh_frame` FDE. The body hash is
`62c13195f03a5f6849942b582d8b680876afc50115615b4bda261f73af00e443`.
Replay decodes every instruction and validates all 29 internal branch targets.
The direct call at `0x3c4a168` is an instruction boundary within caller FDE
`[0x3c4a040,0x3c4a18b)`. This is a direct-call scan, not an exhaustive indirect
xref inventory or recovery of the caller.

Observed interface: RDI/RSI hold operands, RDX the pair index, RCX metadata,
RAX the result. Native vectors occupy metadata +0/+24; pair stride is 32,
quote index +8; token stride is 344, decimal bytes +72/+73. These are adapter
observations, not the layout of the integrated logical metadata types.

`probe.rs` compiles the owned kernel with those fields. Two compiler objects
are identical. Its complete 421-byte text has **397/421 raw-equal bytes**;
all **397/397 non-relocation bytes** match. The other 24 bytes comprise exactly
six compiler relocations: three `R_X86_64_PC32` Location operands and three
`R_X86_64_GOTPCREL` panic call operands, each with addend -4. Replay requires
zero compiler placeholders and verifies the target displacement destination
for every operand; masking is not permission to ignore arbitrary differences.
Full raw bodies, hashes, relocations and CFG edges are in `offline.log`.

Target Location records are at `0x6476a48`, `0x64768d8`, `0x6476678`, carrying
`l1/src/spot_meta.rs` line/column 1206:57, 119:33, 590:25. Their file pointer
words are zero; `R_X86_64_RELATIVE` addends resolve all three to `0x432b6f`.
Call slots `0x64df830` and `0x64df620` likewise have zero file words and resolve
to FDEs `[0x1680c10,0x1680c29)` and `[0x1680cbf,0x1680cfc)` respectively.
Their complete body hashes are pinned. Compiler symbols identify the
corresponding `Option::unwrap_failed` and bounds-check panic roles. Native
panic internals and generated compiler panic Locations are not claimed equal.
The only calls in the compared body are these panic paths; the successful
arithmetic and power construction require no out-of-line helpers or tables.

## Validation

`replay.py` runs offline with no arguments from repository root and writes
only ignored temporary files below `work/`. It authenticates the entire target,
parses FDEs and relocations using pyelftools, and disassembles with Capstone
5.0.7. Compiler: rustc 1.95.0 (59807616e 2026-04-14), edition 2024, opt-level 3,
overflow checks enabled, one codegen unit. There is no LTO, captured-code
execution, public networking, external dependency download or new Cargo graph.
The actual crate is built offline/locked, with at most two jobs.

The 75,082-case deterministic corpus includes all 65,536 decimal byte pairs,
all representable powers of ten with neighboring operands, u32/u64 boundaries,
4,096 deterministic operand pairs, and invalid pair/token/decimal metadata
with zero and nonzero inputs. The Python integer oracle expresses premature
truncation as a loss from the exact wide product, independently of the Rust
branch implementation. Every successful metadata case also agrees with the
compiled native-layout adapter. The deliberately absent base token checks
that this helper does not inherit the price-conversion lookup rules.

Controls reject all 842 one-bit-per-byte mutations across both complete text
bodies, a shifted extent, a wrong compiler call symbol, five redirected ELF
relocation addends, and a changed panic line. Semantic controls distinguish
wide-then-divide (5,358 cases), always-divide-first (2,006) and divide-smaller
(7,589). These are corpus counts, not exhaustive behavioral equivalence.

```sh
P=research/work-items/RE-004-i3908-assets-rebuild-scaled-product
python3 -B "$P/replay.py" > work/scaled-product-replay.log
cmp "$P/offline.log" work/scaled-product-replay.log
cargo test --offline --locked -j 2 --manifest-path src/node115-assets/Cargo.toml
make doctor verify
make reproduce
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

See `checks.txt` for verification results and the corrected initial relocation
assumption. Full shared suite/catalogue verification belongs to the coordinator.

## Limits and next question

The integrated API returns existing `MetaError` variants where native code
panics; it intentionally does not expose native vector ABI or reproduce panic
strings/stack traces. The native-layout adapter verifies the kernel, not the
entire logical metadata implementation's machine code. Opaque fields remain
opaque. Original source names, complete metadata producers, panic helper
identity, relocation placement, exception metadata equality, whole-module and
whole-ELF identity remain open. This body was already registered by batch 19,
so it must not be counted twice. Next recover the consuming caller's output
and refusal handling at `0x3c4a040`, without inferring units from this helper.
