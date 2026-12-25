# RE-004-i3908-pair23-A-spot · Selecting the sender's activation fee

When a spot balance is insufficient, can one perpetual DEX pay before a
later quote token is considered? Yes. In `earlier_perp`, DEX 7 pays the
first candidate's fee even though the next token's spot balance suffices.

Component `assets`, issue #3908. Linux x86-64 node #115 only,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `979e2fa219541d989738686f494d3d5c00d0d557`. The relevant
sources were unchanged at `dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`.
The target observations below use ELF VAs. Names for the DEX fields,
quantities and flag are interpretations.

## Delta

[The prior fallback check](../RE-004-node115-i3908-a/README.md) started
inside the loop at 0x2bfca8c with a supplied price, hold decision and DEX
capacity. [The paid-fee comparison](../RE-004-i3908-spot-send-fee-paid/README.md)
excluded DEXes. Here the interpreter enters the selector at 0x2bfc4e0.
It follows the quote search, price, scaled division, hold, DEX scan, account
lookup, position fold, reserve check, cleanup and result construction
through return or a metadata panic. No fixture supplies the result of
the division, balance or margin helpers.

The new `node115_assets::spot_fee` implementation on
`SpotTransferCreditState` uses the existing `quote_token_unit_px`,
`usdc_ntl_x100_to_wei` and
[quantity_source::quantity](../RE-001-node115-quantity-source/README.md).
No new dependencies. The selector returns a plan and never debits funds.

## Observations

- Both E8 calls in `0x2bfd360..0x2c0045a` at 0x2bfdea2 and 0x2bfff48
  reach `0x2bfc4e0..0x2bfcecd` (2,541 bytes). RDI points to the result,
  RSI the exchange, RDX the address, RCX the fee, R8B the forwarded flag,
  R9 the principal, and the first stack argument is the token. A zero fee
  returns tag 0x1a2, kind zero, with the flag copied to +0x28.
- A zero status at 0x2bfc618 restricts candidates to the sent token.
  Otherwise 0x3d71740 collects zero-status tokens in map order. The
  threshold byte at +9 is set by `cmp r13,0xf4240` / `setae sil`
  (0x2bfc75f, bytes `4981fd40420f00400f93c6`).
- The empty list produces 0x105 even for the largest u64 fee. Above
  1,844,674,407,370,955 the first candidate still calls 0x3c49360 at
  0x2bfcce8 before returning 0x154. This can panic at spot_meta.rs
  119:33 or 1055:9. A bad second scale at 1206:57 cannot preempt that
  overflow. Within the limit, 0x4217e60 divides the wide product using
  0x63efec0, rounding down. A fee of 1 at two decimals can select kind
  1 with zero units.
- Addition at 0x2bfcad0 carries to 0x154 for fee plus same-token
  principal. A carry in the hold calculation at 0x3bf4fa0 instead
  permits the DEX scan. At 0x2bfcb25 the dividend is the converted fee
  alone, rounded up to a multiple of 100 then divided by 100.
- DEX rows at exchange +0x7c8/+0x7d0 have stride 0x510. Marker +0x378
  must equal 2^63 and collateral +0x58 must match. 0x2bfcbed calls
  0x446bdd0. Its 0x3beb980 mode-4 fold uses the position's signed
  value and requirement. A normal address also subtracts the reserve.
  In `reserved` and `special`, the same base and reserve give different
  results because 0x421a520 excludes the special address from that
  subtraction. The unsigned comparison and branch are at 0x2bfcbf3
  (`4c39f072a8`).
  Equality suffices. The first sufficient row supplies +0x50 to output
  +0x10. Kind 2 also writes the rounded debit and original units at
  +0x18/+0x20. Two rows with one unit each cannot cover a two-unit debit.
- A failed candidate appends the token and its fee to the vector at
  output +0x20 of tag 0x105. A single candidate supplies its token name
  (USDC for zero). Zero or multiple candidates use the 34 bytes at
  0x60e27e. Only the defined fields of each variant are compared.

## Evidence

Change types: non-ui

Test results: 79 distinct synthetic fixtures, each interpreted with both
tree and deque storage (158 runs, two output fills). The same 79
expectations agree with Rust in debug and release. Results include
2 free, 10 spot, 34 perp, 18 unpaid, 7 overflow and 8 metadata panic
cases. 494 of 559 decoded selector instruction starts visited.
The 11 in-memory mutations each changed a defined result.

Proof of change: [cases.tsv](cases.tsv) stores the inputs and defined
output fields. The DEX tuple is marker, PDI, token, signed base, reserve,
position size. A nonzero position uses key 10000, divisor 7, cap 4 and
oracle 13. Token edits are index, size decimals, wei decimals.
[replay.py](replay.py) rederives all results from the pinned ELF using the
paid-fee packet's process-local x86 interpreter. The emulator models
allocator and libc operations and intercepts panic exits. No captured
binary was launched.

Runtime logs: [offline.log](offline.log) retains caller bytes, FDE body
hashes, GOT resolutions, all unvisited selector PCs and changed control
values. [rust.log](rust.log) retains source digests and focused build
and test results. Clippy reported six warnings in existing files.

## Reproduce

From repository root after applying the change. Tested with Python 3.12.14,
Rust 1.95.0 (59807616e), GNU binutils 2.47.20260726 on Darwin 25.6.0 arm64.
The Linux target was cross-checked. Only the host Rust tests ran.
The original tests used an isolated copy of the component with the same
Cargo.lock and sibling dependencies.

```sh
p=research/work-items/RE-004-i3908-pair23-A-spot
python3 -B "$p/replay.py" | diff -u "$p/offline.log" -
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2bfc4e0 --stop-address=0x2bfcecd artifacts/node/115/hl-node
export CARGO_BUILD_JOBS=1 CARGO_TARGET_DIR="$PWD/work/i3908-assets-selector"
m=src/node115-assets/Cargo.toml
cargo +1.95.0 test --manifest-path "$m" --locked --offline --test spot_fee_115
cargo +1.95.0 test --manifest-path "$m" --locked --offline --release --test spot_fee_115
cargo +1.95.0 check --manifest-path "$m" --locked --offline --target x86_64-unknown-linux-gnu
cargo +1.95.0 clippy --manifest-path "$m" --locked --offline --no-deps --test spot_fee_115
rustfmt +1.95.0 --edition 2024 --check src/node115-assets/src/spot_fee.rs src/node115-assets/tests/spot_fee_115.rs
```

## Limits

The tests use valid synthetic table shapes with single-leaf trees,
singleton DEX account and reserve maps, and zero or one cross position.
Oversized and fractional-unit fees probe local behavior without implying
wire reachability. Rust reports quantity diagnostics at the first stop.
Unwinds, allocation failure, inconsistent map rereads, alert continuation
and nested storage identity are outside the comparison. No source-object
byte match, normalization mask, new registered window or gate is claimed.
The integrated hl-node sender still lacks the kind-2 settlement path.
Next, follow the selected plan into 0x2a82ea0 and compare the collateral
debit and fee accounting before wiring it into that sender.

