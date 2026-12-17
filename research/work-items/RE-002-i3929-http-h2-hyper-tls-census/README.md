# RE-002-i3929-http-h2-hyper-tls-census

- **Issue**: `#3929` (Node #115 acceptance audit: unmatched pure-vendor `.text` FDE coverage)
- **Target**: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Compiler**: `rustc +1.95.0 (59807616e 2026-04-14)` (`--release --offline --locked --target x86_64-unknown-linux-gnu`, `lto = "thin"`, `RUSTFLAGS="-C save-temps"`)
- **Attribution**: Strictly `dependency = "vendored-crates"`, `component = "foundation"` (`0` first-party credit, `0` `drop_in_place` glue, `0` `core`/`alloc`/`std` sysroot credit, `0` gate flips).

## Summary

Independent `#![forbid(unsafe_code)]` Rust harness exercising unmodified permissively licensed crates.io sources (`tokio 1.53.1`, `hyper 0.14.29`, `http 0.2.12`, `h2 0.3.26`, `hyper-tls 0.5.0`, `tokio-native-tls 0.3.1`, `native-tls 0.2.14`, `bytes 1.11.1`, `slab 0.4.12`, `jsonrpsee-types 0.26.1`) with x86-64 psABI TLS relaxations (`R_X86_64_TLSGD`, `R_X86_64_GOTTPOFF`, `R_X86_64_TPOFF32`) verified byte-for-byte via `tools/byte_progress.py:relaxation_bytes()`.

- **New unmatched pure-vendor FDEs**: `105` complete `.eh_frame` `.text` FDEs (`node115-i3929-h2-*`)
- **Total bytes**: `34,885 B` (`29,614 B` raw-equal, `0` raw-equal FDEs, `8` TLS-relaxed FDEs, `55` Location-proven FDEs, `0` rejected first-party Location xrefs, `0` overlaps)
- **Per-crate breakdown**:
  - `tokio 1.53.1`: `54` FDEs (`22,602 B`) — `Harness::{poll, shutdown, drop_join_handle_slow}`, `raw::dealloc`, `AsyncWrite::poll_write_vectored`, `CachedParkThread::block_on`
  - `http 0.2.12`: `7` FDEs (`6,517 B`) — `HeaderMap::try_reserve_one`
  - `hyper 0.14.29`: `23` FDEs (`2,741 B`) — `Error::with`, `NotEof::fmt`, `date::extend`, `Server::bind`
  - `slab 0.4.12`: `4` FDEs (`1,124 B`) — `Slab::insert_at`
  - `jsonrpsee-types 0.26.1`: `2` FDEs (`838 B`) — `params::invalid_params`
  - `native-tls 0.2.14`: `6` FDEs (`402 B`) — `Error::source`
  - `hyper-tls 0.5.0`: `3` FDEs (`357 B`) — `MaybeHttpsStream::AsyncWrite`
  - `h2 0.3.26`: `4` FDEs (`204 B`) — `Peer::fmt`
  - `bytes 1.11.1`: `2` FDEs (`100 B`) — `Chain::remaining`

## Reproduction & Verification

```bash
CARGO_TARGET_DIR=work/i3929/target-h2 RUSTFLAGS="-C save-temps" \
  cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path research/work-items/RE-002-i3929-http-h2-hyper-tls-census/harness/Cargo.toml

PYTHONDONTWRITEBYTECODE=1 python3 \
  research/work-items/RE-002-i3929-http-h2-hyper-tls-census/census.py --verify

(cd research/work-items/RE-002-i3929-http-h2-hyper-tls-census && sha256sum -c MANIFEST.sha256)

PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v \
  tests/test_audit_i3929_http_h2_hyper_tls_census_115.py
```

## Replay overlap repair (#3929)

At `ca525dd2bdd1548890075e17cafe9bb93f36adc2`, the scoped unittest
reproduced `occupied overlap at 0x14765b0`. The test and census verifier
were unchanged from the reported `7b56eb223` base. The occupancy scan
counted later comparisons of this census as competing windows. The
shared placement helper requires a registry promotion; these five Tokio
link packets still have the original census entries in the registry.
No registry or shared-tool changes are needed for this bounded repair.

The verifier recognizes only the six exact evidence-file SHA-256 values
in `REVIEWED_REPLAYS`, and only records with an original census extent
and target-body digest (and the same ID when supplied). Other records,
changed evidence, changed extents and changed target digests remain
occupied. No target/source bytes, masks, historical counts, or original
negative controls change. The RPC packet's seven other records are not
exempted. This is duplicate evidence recognition, not new coverage.

Static Linux x86-64 replay against the target digest above established:

| Later evidence packet | Same-census FDEs | Bytes | Relocation-field controls | Alternate placements | Single-bit controls |
| --- | ---: | ---: | ---: | ---: | ---: |
| RE-002-node115-tokio-h2-block-on-link | 1 | 624 | 24 | 90 | 624 |
| RE-002-node115-tokio-h2-dealloc-link | 12 | 816 | 48 | 168 | 816 |
| RE-002-node115-tokio-h2-task-handles-link | 25 | 8,384 | 335 | 1,546 | 8,384 |
| RE-002-node115-tokio-h2-task-polls-link | 12 | 12,526 | 528 | 2,688 | 12,526 |
| RE-002-node115-tokio-h2-vectored-write-link | 6 | 490 | 12 | 96 | 490 |

Each packet's unchanged `verify.py` passed using the original registry:

```sh
mkdir -p work/replay-8-original
git show 01575904e0c37539c0959ccd327fc97bebb8b0b6:research/byte-windows/deps-wave-3929.json > work/replay-8-original/windows.json
for kind in block-on dealloc task-handles task-polls vectored-write; do
  python3 -B research/work-items/RE-002-node115-tokio-h2-$kind-link/verify.py \
    --registry work/replay-8-original/windows.json --input-root .
done
```

The original `census.json` and `bodies.bin` are byte-identical to that
Git pin. The scoped test still verifies all 105 original FDEs, 34,885
bytes, 29,614 raw-equal bytes, exact FDE bounds, relocation qualification,
location attribution, and packet manifest entries.

The remaining overlap is `RE-011-node115-evm-rpc-identity-batch-8`'s
explicit independent check of `0x2d10d80..0x2d10f23`: 419 bytes, 333
raw-equal, 22 relocations. Its README assigns registration to this census.
The added test compares its retained source body to authenticated #115
bytes and rejects a changed body byte, a shortened extent and a missing
relocation. It also checks all 56 linked bodies against the target and
rejects evidence/path/extent/digest/attribution drift in the overlap rule.

Running that RPC packet's unchanged `verify.py` rebuilt all eight source
bodies identically and passed all target comparisons and negative controls,
but exited with `rebuild drift: records.json`. Diagnostic comparison found
only its `inputs` hash for `src/node115-block-number-text/src/lib.rs`
changed, from `8c4b755cce51a8f675dfbf0f0959bb4e0564524862d2524e81f8f29559fb25d8`
to `7092865758776c2d652f1b0856a95b0e84c63a9654708e53dd3847aa53cad21b`.
Every record and all retained source-body bytes agreed with the fresh build.
That separate packet failure is preserved and belongs to its owner.

Environment: Python 3.12.3, GNU binutils 2.42, rustc 1.95.0
(59807616e 2026-04-14). `make doctor` reported analysis ready; exact rebuild
readiness remains false. `make verify` passed before repair; missing
indexes were generated with `make index fde-index` (135,313 FDEs, target
digest verified). No captured executable was run. Full-suite, catalogue
and integration validation remain the coordinator's responsibility.

Scoped validation: `python3 -B -m unittest discover -s tests -p
test_audit_i3929_http_h2_hyper_tls_census_115.py -v` passed all four tests
(31.101 seconds): 105 FDEs / 34,885 bytes / 29,614 raw-equal bytes,
zero occupied overlaps, zero first-party leaks, and the existing 15
same-extent supersessions. `git diff --check` passed.
