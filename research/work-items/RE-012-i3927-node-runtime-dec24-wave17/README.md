# RE-012 #3927, dec24 wave 17: opening a RocksDB database (2 FDEs, 2,877 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run.
- Result: `0x2a0e110` (1,392 B) is rocksdb 0.21.0 `DB::open` and `0x2a0db40` (1,485 B) is `DB::open_for_read_only`.
  Every byte outside the relocation fields is equal over each complete `.eh_frame` FDE. Component node-runtime, tagged
  `vendored-crates`: the bodies are rocksdb code, so they give no first-party credit.

## Observed

- `0x2a0e110` is called at `0x2ad9269` (function `0x2ad7140`) and `0x2cadefc` (function `0x2cad9b0`). It takes the path
  by reference.
- `0x2a0db40` is called at `0x2ae290f` (function `0x2ae27c0`). It takes a 24-byte owned path and frees it. The caller
  passes 1 for `error_if_log_file_exist`.
- In both, the column family list is empty and the code for a non-empty list is gone. Both share `open_raw` at
  `0x2a0e800` and the conversion of the option lifetimes at `0x235ccf0`, registered before.
- `tools/unwind_compare_115.py` gives `equal` for `0x2a0db40` and `padding` for `0x2a0e110`.

## Inferred, not established

- The path type. `PathBuf` and `String` gave the same comparison result in the probe builds, so the harness uses
  `PathBuf` without evidence for it.
- That the callers are async bodies. When ordinary functions call `DB::open`, the compiler inlines it into them and
  leaves a 5 KB `open_cf`; with async callers `DB::open` stays one function with the column family code removed.
- Three codegen units and the three users of the `io::Error` vtable are build conditions, not findings about the original
  build. Without the vtable users the sizes are the same, but two instructions in each function load the error instead
  of taking its address.

## Harness

`harness/ffi` replaces librocksdb-sys: it includes the vendored bindings file and has no build script, so the C++
library is not built. Its functions stay undefined at link time. The rocksdb crate in `src/` is used unchanged.

## Checks

`verify.py` checks the target digest, the complete FDEs, equality outside relocation fields, that each direct call lands
on an FDE start or in the PLT, that referents and destinations correspond one to one, and the address of
`_rjem_sdallocx` and `_Unwind_Resume`. `--rebuild` makes two offline builds, each with an empty `CARGO_HOME`, and
requires the committed bodies. `--self-test` rejects one flipped bit at every byte outside the relocation fields plus
twelve structural corruptions.
