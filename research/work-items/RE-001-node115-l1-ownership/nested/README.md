# RE-001 #3929 · Nested fee state decoding

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and comparison baseline `b63d78672951b554b8b8351e228a617755ccd626`.
All addresses are ELF VAs. Extents have exclusive ends. Static only.

## Evidence

The [original inventory](../README.md) left one of four FeeRateMap
callers unallocated. [comparison.json](comparison.json) preserves the
two duplicate-field blocks, instruction and data addresses, calls relevant
to this path, target and compiled hashes and symbol lengths.

* 0x30673b0 calls 0x36a5440 twice and 0x451b950 twice. Four LEAs at
  0x3068d82..0x3068da4 converge on one length-one slice construction,
  then a duplicate-field diagnostic. Their initial bytes spell s, t, r,
  b. Reading past those bytes would incorrectly attribute adjacent
  Vault and Bridge2 literals to this function.
* 0x451b950 checks marker 0xc0 twice and its only call at 0x451ba06
  reaches 0x31d8560. That callee references the FeeTrial three-element
  diagnostic via slot 0x6462940 and builds duplicate diagnostics for
  n, b and e. It also calls both 0x36a5440 and 0x2f58790.
* 0x329f6a0 calls 0x30673b0 directly and via 0x451a350. The latter
  has the same two marker tests and a single direct call. Its baseline
  registration is a dependency comparison from an opaque container,
  insufficient to name the payload. The outer caller stays unassigned.

## Inference and implementation

The [existing Rust harness](../../RE-008-alt-exchange-book-records/harness/l/src/exch.rs)
defines UserFeeState with r, b, t, s including optional FeeRateMap and
FeeTrial fields. The field set and nested edges support this type at
0x30673b0. The two smaller functions look like rmp-serde option decoders.
Treat them separately as generic dependencies. On the parent snapshot
plus its 0x36a5440 registration, propose **246** fee allocations, adding
one UserFeeState specialization. Using this packet's candidate comparisons
gives 80 raw, 164 relocation-only, two unequal and zero unattempted in
that bounded proposal. The registry alone still lacks both long comparisons.
This counts typed visitor specializations by payload, consistent with the
parent allocation. It does not establish first-party authorship of
rmp-serde or exclude other fee functions.

| Candidate | Target extent | Target bytes | Compiled bytes |
|---|---|---:|---:|
| UserFeeState any_inner | 0x30673b0..0x3068fcf | 7199 | 6799 |
| FeeTrial any_inner | 0x31d8560..0x31d99bc | 5212 | 6235 |
| Option UserFeeState | 0x451a350..0x451a47b | 299 | 242 |
| Option FeeTrial | 0x451b950..0x451ba68 | 280 | 269 |

Two locked builds agree on all four complete STT_FUNC hashes. All fail
the extent check. No masks, truncation, byte credit or registration.
The 0x451a350 mismatch is for this typed candidate only. No change to
the earlier comparison. Field order, layout, defaults, downstream calls,
unwind equivalence and the outer type remain unresolved. Next compare
the nested option discriminant loads against Date and Boms layout variants.

## Replay

From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, rustc 1.95.0 (59807616e) and offline vendored inputs.
This reuses the parent's exact release ThinLTO build with overflow checks.

```sh
p=research/work-items/RE-001-node115-l1-ownership/nested
out=$(mktemp -d "$PWD/work/nested.XXXXXX")
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
for b in first second; do
  (cd research/work-items/RE-008-alt-exchange-book-records/harness &&
    CARGO_TARGET_DIR="$out/$b" cargo +1.95.0 build --release -j 4 --offline --locked)
done
python3 "$p/verify.py" "$out"/{first,second}/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```
