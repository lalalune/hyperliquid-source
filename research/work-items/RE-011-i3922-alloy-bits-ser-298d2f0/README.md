# RE-011 #3922 · `alloy-primitives` `FixedBytes<20>` and `FixedBytes<32>` JSON deserializers (`0x298d2f0`, `0x298e150`)

- **Component / allocation:** `foundation` (`dependency: vendored-crates`, crate `alloy_primitives`; no first-party credit, no gate change).
- **Tracking issue:** Part of `#3922` (clears 2/2 unmatched call targets in [`RE-011-node115-evm-rpc-binary-inventory`](../RE-011-node115-evm-rpc-binary-inventory/calls.tsv) and 1/1 in [`RE-001-node115-assets-binary-inventory`](../RE-001-node115-assets-binary-inventory/calls.tsv)).
- **Target:** Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read-only static analysis; neither the captured node nor the built harness is executed.
- **Claim status:** Byte comparisons, FDE/CFI/LSDA parity, relocation resolution, jump-table entries, vtable metadata, panic locations, and caller instructions are observations. Crate release compatibility and upstream origin are inferences limited to the checked witnesses.

## Result

Supersedes the two non-relocation-qualified same-extent rows (`node115-i3929-hse2-298d2f0`, `node115-i3929-hse2-298e150`) in `research/byte-windows.json` in place, preserving each original wave-2 record verbatim in `prior_candidate`. Both complete FDEs compile cleanly offline with `rustc 1.95.0` ThinLTO to **0 non-relocation byte differences**, byte-identical `.eh_frame` CFI programs (`53 B`, `zPLR`), byte-identical `.gcc_except_table` LSDAs (`88 B`: `84 B` header/call-site/action span across 13 call sites plus `4 B` filter-list terminator and zero alignment padding), and all `39/39` relocation fields resolved per function:

| Window ID | ELF VA Extent | Bytes | Prior Raw / Fixed | New Raw / Fixed | Fixed Diffs | Relocs | CFI / LSDA |
| --- | --- | ---: | --- | --- | ---: | ---: | --- |
| `node115-i3929-hse2-298d2f0` | `0x298d2f0..0x298d9a7` | 1,719 | `1,567` / `1,559/1,563` | `1,571` / `1,563/1,563` | `0` | 39 | identical / identical |
| `node115-i3929-hse2-298e150` | `0x298e150..0x298e7fe` | 1,710 | `1,558` / `1,550/1,554` | `1,562` / `1,554/1,554` | `0` | 39 | identical / identical |
| **Total** | 2 complete FDEs | **3,429** | `3,125` / `3,109/3,117` | **`3,133` / `3,117/3,117`** | **`0`** | **78** | **2/2** |

Impact over explicit denominators:

- **Registered raw-equal gain:** `+8` raw-equal bytes (`3,125 -> 3,133` across `3,429` aligned bytes; `+8` equal non-relocation bytes `3,109/3,117 -> 3,117/3,117`, `+3,429` relocation-qualified bytes).
- **`evm-rpc` call-target inventory (`RE-011-node115-evm-rpc-binary-inventory/calls.tsv`):** clears `2/2` unmatched call targets (`0x298d2f0` with 5 callers starting at `0x1f2ab10`, `0x298e150` with 6 callers starting at `0x1e6e3c0`; qualified call targets `625/637 -> 627/637`, unmatched `2 -> 0`).
- **`assets` call-target inventory (`RE-001-node115-assets-binary-inventory/calls.tsv`):** clears `1/1` unmatched call target (`0x298d2f0` called from `0x1e4ae40`; qualified call targets `1,631/1,633 -> 1,632/1,633`, unmatched `1 -> 0`).
- **Remaining `hse2` non-relocation-qualified windows:** `7 -> 5` (out of 63 live wave-2 rows).

## Root Cause of the Prior 4-Byte Difference

Both functions are `<alloy_primitives::bits::fixed::FixedBytes<N> as serde_core::de::Deserialize>::deserialize::<&mut serde_json::de::Deserializer<serde_json::read::StrRead>>` (`N = 20` and `N = 32`).

The prior `RE-002-i3929-harness-same-extent-wave2` candidates were compiled against `const-hex 1.20.0`, where `decode_to_array_inner` calls `decode_to_slice_inner(input, &mut output)?; Ok(unsafe { array_assume_init(output) })` over `&mut [MaybeUninit<u8>]`. That caused LLVM to emit the two overlapping 4-byte stores lowering the 7-byte `llvm.memcpy` in `bb77.i` in `(low, high)` order (`mov [rsp+0x38], eax; mov [rsp+0x3b], ecx` at `+0x242` for `N=20`; `mov [rsp+0x30], eax; mov [rsp+0x33], ecx` at `+0x251` for `N=32`), producing the 4 differing fixed bytes `[0x243, 0x245, 0x247, 0x249]` and `[0x252, 0x254, 0x256, 0x258]`.

Node `#115` instead links `const-hex 1.14.0/1.14.1` (proven independently at `0x167a9c0` in [`RE-002-i11387-const-hex-release-ambiguity`](../RE-002-i11387-const-hex-release-ambiguity/README.md)), where `decode_to_array_inner` calls `decode_to_slice_inner(input, output_slice).map(|()| unsafe { array_assume_init(output) })`. Building the exact same harness with `const-hex 1.14.0` (or `1.14.1`) causes `rustc 1.95.0` to emit the `(high, low)` store order matching `#115` with `0` non-relocation diffs.

## Harness, Provenance, and Controls

- **Harness (`harness/`):** `#![forbid(unsafe_code)]`, MIT-licensed independent probe compiled with `rustc 1.95.0`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `-Csymbol-mangling-version=v0`, `-Csave-temps`, `-Clinker=true`.
- **Build device:** `KeepIoDrop` takes the function pointer `std::ptr::drop_in_place::<std::io::Error> as *const ()` inside the `FixedBytes<N>` codegen unit so ThinLTO preserves its pointer ABI instead of internalizing it into a value-passed `fastcc` argument (which would shorten both bodies by 6 bytes). This is a build device, not a claim about `#115`'s codegen partition.
- **Pinned upstream crates (100% offline):**
  - `alloy-primitives = "=1.6.1"` (`MIT OR Apache-2.0`, local Cargo cache).
  - `const-hex = "=1.14.0"` (`MIT OR Apache-2.0`), staged by `build.sh` from the repository's audited archive `research/work-items/RE-002-i11387-const-hex-release-ambiguity/sources/const-hex-1.14.0.crate` after verifying SHA-256 `4b0485bab839b018a8f1723fc5391819fea5f8f0f32288ef8a735fd096b6160c`. Upstream licenses are retained alongside this packet in [`const-hex-LICENSE-MIT`](const-hex-LICENSE-MIT) and [`const-hex-LICENSE-APACHE`](const-hex-LICENSE-APACHE).
  - `serde = "=1.0.229"`, `serde_core = "=1.0.229"`, `serde_derive = "=1.0.229"` (`MIT OR Apache-2.0`, vendored under `src/node-runtime/vendor/`).
  - `serde_json = "=1.0.152"` (`MIT OR Apache-2.0`, features `raw_value, unbounded_depth, preserve_order`, vendored under `src/global-constants/vendor/serde_json-1.0.152/`, matching `#115`'s panic locations `read.rs:570:9`, `de.rs:1434:17`, and `de.rs:1445:17`).
  - `tikv-jemallocator = "=0.6.0"` / `tikv-jemalloc-sys = "0.6.1+..."` (`MIT OR Apache-2.0`; bundled jemalloc `BSD-2-Clause`, vendored under `src/node115-risk-spot-keyed-refresh/vendor/`).
- **Reproducibility:** Two clean builds in separate directories (`stage/a`, `stage/b`) produced byte-identical `bodies.bin` (`59411cc873816ab833a8d23fe6d93e4c05f1c8d89954d7bbe49aecdbef4264e9`) and identical `records.json`.
- **Relocation referents (`records.json`):** All `39 + 39 = 78` relocation fields resolve cleanly: 33-entry jump tables verified entry-by-entry on both functions, `FixedVisitor<N>` vtables (`size = 0, align = 1`), all 5 `serde_json` panic `Location` records per function (`read.rs:570:9`, `de.rs:1434:17`, `de.rs:1445:17`), and all 19 distinct callee/GOT/import symbols (`7` harness-compiled callees also match `#115` with `equal body`, `4` compile to different bodies and are bound by position/address only, `7` external/crate callees including `const_hex::decode_to_slice_inner` at `0x167a9c0` are outside the harness unit, and `_Unwind_Resume` resolves to `0x63f0a50`).
- **Build controls:**
  - *Compatibility control (`const-hex 1.14.1`, archive SHA-256 `83e22e0ed40b96a48d3db274f72fd365bd78f67af39b6bbd47e8a15e1c6207ff`):* emits identical 0-diff bodies (`1,571/1,719` raw, `1,562/1,710` raw; CFI/LSDA identical), preserving the `1.14.0/1.14.1` compatibility range rather than claiming an exact release pin.
  - *Negative control (`const-hex 1.20.0`):* exact same harness and lock except `const-hex 1.20.0` reproduces the exact 4-byte store-order residual (`1,559/1,563` diffs `[0x243, 0x245, 0x247, 0x249]` and `1,550/1,554` diffs `[0x252, 0x254, 0x256, 0x258]`).
  - *Negative control (`SliceRead` vs `StrRead`):* `FixedBytes<N>::deserialize<&mut Deserializer<SliceRead>>` has identical extents (`1,719 B` and `1,710 B`) and CFI/LSDA, but fails with `12` fixed-byte differences on each function.
- **Corruption controls (`verify.py --self-test`):** 14/14 rejected (`target_sha256`, `opcode_298d2f0`, `opcode_298e150`, `store_order_298d2f0`, `store_order_298e150`, `reloc_omission`, `binding_swap`, `extent_shift`, `cfi_tamper`, `lsda_tamper`, `jump_table_tamper`, `panic_location_tamper`, `vtable_tamper`, `manifest_tamper`).

## Limits

- Matching two published-crate functions does not establish `#115`'s complete lockfile, private patches, original codegen-unit partitioning, or whole-binary equivalence.
- `const-hex 1.14.0` and `1.14.1` emit identical bytes here; this packet preserves the `1.14.0/1.14.1` range.
- Relocation fields remain masked in the object-level comparison; each destination is statically verified in `#115`, and 4 harness-compiled callees (`0x2694df0`, `0x26944d0`, `0x1d75420`, `0x1d77b20`) have different harness bodies and are bound by call-site resolution only.
- `research/progress.json` is unchanged (`No gate change.`).

## Reproduce

From the repository root on Linux x86-64 with `rustc 1.95.0` and `.venv/bin/python3` (100% offline):

```sh
p=research/work-items/RE-011-i3922-alloy-bits-ser-298d2f0
(cd "$p" && sha256sum -c MANIFEST.sha256)
.venv/bin/python3 -B "$p/verify.py" --self-test
.venv/bin/python3 -B "$p/register.py"
.venv/bin/python3 -B "$p/verify.py" --rebuild
.venv/bin/python3 -m unittest tests/test_evm_rpc_alloy_bits_ser_115.py -v
```
