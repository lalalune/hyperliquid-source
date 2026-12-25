# RE-008 Node #115 Consensus Batch 2 (`0x59664c0`, `0x5a8bec0`)

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Matched Complete `.eh_frame` FDEs (2 functions, 1,235 B, 0 non-relocation diffs)

1. **`0x59664c0..0x596676b` (683 B)** — `ConfigA::clone` (`source/config_clone/main.rs`):
   - Clean-room Rust 1.95.0 ThinLTO (`-Copt-level=3 -Coverflow-checks=yes -Clto=thin -Ccodegen-units=16 -Cllvm-args=-inline-threshold=450 -Cllvm-args=-rotation-max-header-size=2`), 0 external crates.
   - Clones a 166-byte consensus config struct (`3x String`, `4x bool`, `4x u64`, `2x f64`, `Cv`, `u8`, `Option<[u8; 16]>`), matching all 15 relocation bindings (`malloc`, `memcpy`, `Cv::clone`, `handle_error`, `Cv::drop`, `panic_in_cleanup`, `_rjem_sdallocx`, `_Unwind_Resume`) and all 623/623 fixed bytes (`637/683` raw-equal).
2. **`0x5a8bec0..0x5a8c0e8` (552 B)** — `Arc::<Big5a8>::drop_slow` (`source/arc_drop/main.rs`):
   - Clean-room Rust 1.95.0 ThinLTO using in-repo vendored `src/node115-assets/vendor/hashbrown-0.14.5` (`feature="raw"`, `feature="inline-more"`, 0 crates.io dependencies).
   - Reconstructs the `0x1498`-byte `ArcInner` drop order (`LruLike` + `RawTable<Val16Copy>`, `String`, `ExtDrop140`, two `Sub2a8` fields, `Option<OptWrap>` with `Duration` niche `0x3b9aca00` + `std::collections::HashMap<u64, [u64; 5]>` + `Sub40`, `Sub708`, `SubDd8`), matching all 27 relocation bindings and all 444/444 fixed bytes (`459/552` raw-equal).

## Verification

```bash
CARGO_HOME=/tmp/empty-cargo-home PYTHONDONTWRITEBYTECODE=1 python3 -B research/work-items/RE-008-node115-agy-consensus-b2/verify.py --rebuild --check
(cd research/work-items/RE-008-node115-agy-consensus-b2 && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest tests.test_agy_consensus_b2_115 -v
```
