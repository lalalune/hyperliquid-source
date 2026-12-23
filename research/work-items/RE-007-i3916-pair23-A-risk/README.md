# RE-007 #3916 · Owned asset collection and premium selection

Component `risk`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `979e2fa219541d989738686f494d3d5c00d0d557`. MIT. Partial reconstruction.
No gate, registry or captured execution change.

## Question and change

Does an owned Rayon producer carry the oracle fallback and book premium through
one ordered collection? The [original comparison](../RE-007-node115-risk-mark-collect/README.md)
borrows a slice and uses a synthetic quote. Its hashes, sources and negative results remain intact.
The new [owned crate](../../../src/node115-risk-mark-collect/owned/lib.rs) consumes
`Vec<u64>` using `into_par_iter` and calls the existing
[typed premium and impact walk](../../../src/node115-funding-premium/lib.rs)
for each retained asset. A nested, locked workspace isolates this implementation
from the old binary’s pinned Cargo graph. It uses the already vendored Rayon 1.10.0,
rayon-core 1.12.1 and optional tikv-jemallocator 0.6.0. The versions are candidate
inputs. These observations cannot identify a precise upstream revision.

## Evidence

All coordinates are original ELF VAs. [records.json](records.json) retains full
target hashes, FDE records, relative relocations, selected bytes and all emitted
candidate bodies. The verifier reads four FDEs directly, decodes their complete
bodies, checks direct local branch destinations and tests 27 selected sites.
The seed catalogue has no inferred address seeds.

* Caller `[0x2a03d80,0x2a03ea9)` saves a three-word vector. It clears the saved
  length at `0x2a03dbc`, compares capacity to length at `0x2a03dc5`, and branches
  below to the 47-byte assertion at `0x6021b1`. The location at `0x6444098`
  resolves via symbol-zero RELATIVE to `0x446f0f`, ending in `rayon/src/vec.rs`,
  line 197 column 9. `0x2a03e16` calls the split helper. Return and unwind both
  call `0x29f00f0` and conditionally release capacity times eight through
  `0x64df4a0 → 0x635de30`. This is consistent with consuming the allocation.
* Split helper `[0x29f9d30,0x29fa058)` uses a second location record at
  `0x6445198` pointing to the same file at line 221 column 35. These correspond to
  the vendored `DrainProducer::from_vec` assertion and `split_at_mut` call.
  Its calls at `0x29f9d9f` and `0x29f9eb7` reach the fold and join respectively.
  Join `[0x2951bf0,0x2952242)` calls back at `0x2951da8` and `0x2951f82`.
* Fold `[0x24e5d00,0x24e5f87)` tests full-key skip membership before using
  the residue modulo 10,000 for row selection. Bounds records point to
  `books.rs:14:16` and `oracle.rs:438:18`. At `0x24e5e57` the GOT slot
  `0x64e5f70` resolves to `0x44d9060`. The zero comparison at `0x24e5e5f`
  and SETE at `0x24e5e65` select the second word of the 24-byte result row.
  The writes at `0x24e5ec1`, `0x24e5ec5` and `0x24e5ed0` give the asset,
  selector and payload. Selector 0 retains a premium's binary64 bits.
  Selector 1 retains the full unsigned reference word without float conversion.

The [fold analysis](../RE-014-funding-collect-115/README.md) established the
loop, and the [premium packet](../RE-006-node115-funding-premium-source/README.md)
established the two book walks. This work connects them in Rust. Names and
application-level meanings remain inferred. The book rows use selected 32-byte
typed views at +0xa8 and +0xc8 within a 288-byte projection. Oracle rows have
a 96-byte stride and use word zero. These are Rust projections of already
ordered data. Physical tree iteration, aliasing and native error objects remain
open. Panics on cyclic book links and zero-price partial fills are local guards.
Metadata, diagnostic side effects and exact panic payloads remain unverified.

## Reproduce

Run from the repository root after applying the additions. The offline
run used macOS arm64, rustc 1.95.0 (59807616e), the installed
x86_64-unknown-linux-gnu standard library, Python 3.12, Capstone 5.0.7,
pyelftools 0.33 and native build tools for the host allocator. Use a fresh host
build directory so the compiled controls can identify one dependency set.

```sh
p=research/work-items/RE-007-i3916-pair23-A-risk
c=src/node115-risk-mark-collect/owned
w="$PWD/work/owned3916"
export CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=2
cargo +1.95.0 fmt --check --manifest-path "$c/Cargo.toml"
cargo +1.95.0 test --offline --locked --target-dir "$w/host" --manifest-path "$c/Cargo.toml" --test owned -- --test-threads=1
python3 "$p/controls.py" "$c" "$w/host"
cargo +1.95.0 test --offline --locked --features comparison --target-dir "$w/allocator" --manifest-path "$c/Cargo.toml" --test owned -- --test-threads=1
python3 "$p/compare.py" --target-dir "$w/linux"
sha256sum -c "$p/MANIFEST.sha256"
```

The staged replay used the identical crate in an isolated source directory
with the same relative dependency paths. It passed that path as `--crate`.
The [log](offline.log) preserves command output with local paths removed.
The coordinator's baseline doctor and verify passed for the pinned inputs.
This packet makes no claim about full repository tests, catalogue or hosted CI.

## Results and limitations

Three tests passed with each host allocator. Two batches use the [existing
10,000 independent Python model cases](../../../src/node115-funding-premium/tests/reference-vectors.txt)
split by mode, with nonzero dex, reversed order, full-ID overrides, repeated
IDs and skips. With both one and four workers all 9,000 premium payloads and
1,000 fallback words per pass agreed exactly. Separate controls cover empty
and reserved-only vectors, skipped invalid keys, missing book and oracle rows,
invalid metadata even with zero reference, `u64::MAX` and a NaN bit pattern as
raw fallback. Five separately compiled corruptions failed the Rust tests.
This is model replay, with no target instruction execution or concurrency proof.

| Range | #115 bytes | Prior borrowed build | Owned 3 codegen units | Owned 2 codegen units |
| --- | ---: | ---: | ---: | ---: |
| Fold | 647 | 636 | 636 | No separate body |
| Split | 808 | 565 | 811 | 661 |
| Join | 1,618 | 1,218 | 1,161 and 1,202 | 1,602 |

Each profile reproduced identical extracted code in two rustc builds using
the same dependency artifacts. `compare.py` uses a Cargo target-specific
`links` override for prefixed jemalloc declarations during Linux object emission.
There is no native Linux allocator build, link or execution. Both emitted join
copies and the auxiliary `fold_with` and `with_producer` symbols are retained.
The latter bears related ownership logic. The target caller combines
operations and has no proven one-to-one counterpart. Two units place the fold
in a different boundary. Three units give a close-sized helper, but its frame
uses 0x108 bytes and a separate thread-count call. The target inlines registry
selection. Local stack and code differences remain substantive. The older
borrowed profile used a different binary, so this is no causal estimate of
the effect of ownership on code size.

No equal extents in the three named windows, no byte masks, no aligned
credit. The test outputs cannot establish the caller ABI, price helper
identity, cleanup, TLS or allocator closure, an integrated clearinghouse,
a fixed denominator or spot/perp settlement equivalence. Next compare
where Rayon’s bridge callback and thread-count lookup inline relative to
the saved vector in the caller, keeping the owned input and real premium path.
