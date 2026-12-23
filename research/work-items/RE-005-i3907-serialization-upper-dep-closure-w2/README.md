# RE-005 #3907 Slice 2 · Upper-VA Serialization Dependency Closure (`0x52014f0` + 2 Data Objects)

- **Component**: `serialization` (issue #3907, audit #3929).
- **Target**: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed statically as data; never executed.
- **Scope**: Closes the remaining upper-VA (`>= 0x4000000`) dependency-lane serialization gaps:
  1. Code relocation placement for `0x52014f0..0x5201839` (`node115-re005-peer-rows-52014f0`, 841 B, `dependency: vendored-crates`) -> **841/841 raw-equal** (preserving the prior unplaced entry under `prior_candidate`).
  2. `.rodata` jump table `0x928918..0x928928` (16 B, `dependency: vendored-crates`) for `0x5659e00..0x5659f65` (`varint_decode_i64::<SliceReader>`, 4 cases for markers 251..=254 -> offsets `+76, +129, +106, +208`).
  3. `.data.rel.ro` panic `Location` `0x64a1e28..0x64a1e40` (24 B, `dependency: vendored-crates`) for `z_forks/bincode-fork/src/enc/write.rs:78:9` (`R_X86_64_RELATIVE` addend `0x439c31`, already covered by `node115-serialization-diagnostics-439c31`).
  *(The companion `alloc` Location `0x64a2068` referenced at `+803` of `0x52014f0` is already registered in `research/data-windows/dep-rust-alloc-src-locations.json` and is cross-checked by `verify.py` without registering a duplicate.)*

## Compiler Sources and Method

- **`0x52014f0` (841 B)**: Rebuilt offline with `rustc +1.95.0` (`--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0 -Clto=thin -Ccodegen-units=7 -Csave-temps`) from the clean-room MIT harness in `RE-005-node115-serialization-peer-row-encoders/harness/`. All 12 relocation fields of `size_map` are verified zero in the unplaced compiler section (`unplaced_code.bin`, SHA-256 `2903b7cddbd6132f0647aa7a546c2e98e40b8622a369ba9aec231be59f0e3d3d`) and placed via `S + A - P` from observed #115 call/data/GOT VAs into `placed_code.bin` (841/841 bytes match #115; FDE range, CIE, and CFA program match #115).
- **`0x928918` (16 B)**: Rebuilt offline (empty `CARGO_HOME`) from the clean-room MIT harness in `RE-005-node115-serialization-upstream-seq-varint/harness/` (`seq_decode`). Extracts `varint_decode_i64` (357 B) and its 4 relative `i32` jump-table targets (`+76, +129, +106, +208`), verifies all 4 land on decoded Capstone instructions in `0x5659e00..0x5659f65`, and computes `0x5659e00 + offset - 0x928918` (16/16 placed bytes equal #115).
- **`0x64a1e28` (24 B)**: Rebuilt offline with `rustc +1.95.0` from checked-in MIT `bincode 2.0.1` (`z_forks/bincode-fork`) and `RE-005-i3907-serialization-diagnostic-objects/operations.rs`. Extracts the 24-byte `enc/write.rs:78:9` `Location` section (`000000000000000025000000000000004e00000009000000`) with `R_X86_64_64` referencing `"z_forks/bincode-fork/src/enc/write.rs"`.

## Reproduce

```sh
p=research/work-items/RE-005-i3907-serialization-upper-dep-closure-w2
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_NET_OFFLINE=true python3 -B "$p/verify.py" --build
python3 -B "$p/verify.py"
python3 -B tools/run_tests.py tests --only test_serialization_upper_dep_closure_w2_115.py
```

## Limits

- Placed displacements for `0x52014f0` and `0x928918` and dynamic `R_X86_64_RELATIVE` addend for `0x64a1e28` use observed #115 link coordinates; whole-image linking remains open.
- No acceptance gate is flipped by this packet alone; gate closure is performed in the companion denominator packet once both Slice 1 and Slice 2 land.
