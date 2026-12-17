# RE-015 · `global_constants` CGU 40/40 in one build (serde_json 1.0.150–1.0.152, memchr ≤ 2.8.2)

- **Component / issue**: `constants`, #3909 (identity gate, partial)
- **Target**: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain**: rustc/cargo 1.95.0, `opt-level=3`, `lto="thin"`, `overflow-checks=true`, tikv-jemallocator 0.6.0, serde 1.0.230, **serde_json 1.0.152** (`raw_value`, `unbounded_depth`), **memchr 2.8.2**. Python 3.12.3, Capstone 5.0.7.
- **Static only**: the captured node is read, never executed. No byte transplantation. The harness is the [reloc-placement harness](../RE-015-i3909-cgu-reloc-placements/harness/) with only the two dependency pins changed.

## Observation

The earlier constants packets left `Deserializer::peek_error` (`0x1775ee0`, 102 B) and `Deserializer::error`
(`0x1776c20`, 71 B) unmatched because their build (serde_json 1.0.154, memchr 2.8.4) inlines
`SliceRead::position_of_index`. In node #115 both call one out-of-line, argument-promoted copy at `0x5c56920`
(`rdi=slice.ptr, rsi=slice.len, rdx=index`, direct `call rel32`; 25 call sites across the binary).
The foundation lane already linked these three windows in
[RE-002 json-read-positions](../RE-002-node115-json-read-positions-link/) and
[RE-002 json-reader-error-copies](../RE-002-node115-json-reader-error-copies-link/) with a separate probe.
This packet adds the constants-lane result: **one** harness build reproduces **all 40 FDEs of the CGU
`0x1772f80..0x1778ad7` (23,050 / 23,050 B) and `0x5c56920` at the same time**.

| Metric | Value |
| --- | ---: |
| CGU FDEs (from `.eh_frame`, `tools/fde_extents.py`) | 40 |
| Relocation-qualified, zero non-masked byte differences | 40 / 40 (23,050 B) |
| Raw-equal bytes before masking | 21,494 / 23,050 |
| Extra window `0x5c56920` (`position_of_index`, 184 B) | relocation-qualified |
| Distinct (our destination → node destination) pairs | 219, one-to-one, consistent with the window matches |
| `core::panic::Location` records referenced | 21: line and column equal on all 21. 16 differ only in path (`/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/…` vs the crates.io path) |

**Mask** (stated exactly): the 4-byte displacement of every RIP-relative memory operand and of every rel32
call/jmp/jcc whose destination is outside the function. In-function branches are compared unmasked. Each
masked field becomes a destination pair, and all pairs together must form a bijection. When several of our
functions match one node FDE (identical monomorphizations), a candidate is kept only if it is consistent
with pairs already bound. The remaining candidates are byte-identical after masking and have identical node
destinations (`byte_identical_equivalent_candidates` in `records.json`).

## Version discrimination (controls.log)

| serde_json / memchr | CGU FDEs | `0x5c56920` |
| --- | ---: | --- |
| 1.0.154 / 2.8.4 (previous harness) | 38 | unmatched (inlined) |
| 1.0.154 / 2.7.6 | 38 | unmatched (exported, `&self` ABI, GOT call) |
| 1.0.149 / 2.8.4 | 35 | unmatched |
| 1.0.140, 1.0.145, 1.0.149 / 2.7.x | 37 | matched |
| 1.0.150, 1.0.151, 1.0.152 / 2.7.6 | **40** | matched |
| 1.0.152 / 2.7.0, 2.8.0, 2.8.2 | **40** | matched |
| 1.0.152 / 2.8.3, 2.8.4 | 38 | unmatched |

Inferences: the vendored serde_json is consistent with crates.io 1.0.150–1.0.152. All 16 vendored
`Location` line/column pairs agree. `read.rs` is identical from 1.0.138 to 1.0.152, and `de.rs` line numbers do
not change from 1.0.150 to 1.0.152. This corrects the "1.0.145–1.0.149 era" guess in
[the first-party packet](../RE-015-node115-constants-first-party-100pct-byte-matches/). memchr is in
2.7.0–2.8.2. With serde_json 1.0.153 or later, `position_of_index` is exported, which blocks argument promotion.

## Open (not claimed)

- Which of 1.0.150 / 1.0.151 / 1.0.152 is vendored. The 1.0.152 `"-0"` change in `de.rs` (line 948) lies outside this CGU.
- The vendored path strings (`z_vendor/serde_json`) are not reproduced. Only line and column are compared.
- The identity gate also needs the CGU `.rodata` / `.data.rel.ro` data, GOT and unwind records, the
  cross-CGU inlined consumer `0x2e11b00`, and `STATIC_CONFIG` zero-fill/runtime state. **No gate is flipped.**

## Reproduce

```sh
p=research/work-items/RE-015-node115-constants-serde-json-residual-pair
python3 $p/verify.py                 # offline: committed bodies vs node #115
python3 $p/verify.py --rebuild       # cargo +1.95.0 --locked rebuild; must reproduce records.json + bodies.bin
python3 -m unittest tests.test_constants_serde_json_residual_pair_115 -v
(cd $p && sha256sum -c MANIFEST.sha256)
```
