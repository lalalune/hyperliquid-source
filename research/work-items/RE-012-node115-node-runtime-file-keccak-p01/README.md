# RE-012 node #115: Keccak-256 of a file (0x15b8b50)

Issue #3927 (node-runtime-p01 part list). Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One window: `0x15b8b50..0x15b8cc3` (371 bytes, one complete `.eh_frame` FDE), component `node-runtime`.
The compiled body equals #115 outside its 8 four-byte relocation fields (32 bytes). Those fields in `placed.bin` hold
destinations decoded from #115 operands, not linked addresses; every other byte comes from the compiled harness.

## Observations (from #115)
- `0x15b8b50(ret, path_ptr, path_len)` calls `std::fs::read::inner` (GOT `0x64e09b8`, registered `node115-thinlto-5ca4d50`).
  An `isize::MIN` capacity (Err niche) goes to `0x15022a0(&path, io_error)`, whose result is stored at `ret+8` with tag 1.
- Otherwise it zeroes a 32-byte output, sets up a 0xe0-byte Keccak state with rate `0x88` and delimiter `1`
  (`Keccak::v256`), calls tiny-keccak `update` (GOT `0x64e0148` -> `0x5cda910`) and, after copying the state,
  `finalize` (GOT `0x64e0150` -> `0x5cdad40`), writes the 32 bytes to `ret+1`, frees the buffer (`sdallocx`), and only
  then stores tag 0 (one `bpl` store shared with the Err path).
- `0x15022a0` formats `"read_file_to_bytes {}: {}"` (template at `0x43995a`) with `anyhow::__private::format_err` and
  drops the `io::Error`: it is the error closure of `read_file_to_bytes` (`src/node115-base/src/file_read.rs`).
- The only references are two GOT calls (slot `0x64e1448`) at `0x15a1713` and `0x15a1a8c`, inside the node download and
  verification code next to `0x15a3970` (node-runtime). The window is attributed to `node-runtime`.

## Compiled source (`harness/`)
- `harness/base` stands in for the foundation crate: `read_file_to_bytes` and `read_file_to_string` are copied from
  `src/node115-base/src/file_read.rs`; `io_error_glue` keeps `drop_in_place::<io::Error>` address-taken.
- `harness/src/main.rs`: `file_keccak256(path) = base::read_file_to_bytes(path).map(|bytes| keccak256(bytes))`, where
  `keccak256<S: AsRef<[u8]>>(bytes: S) -> [u8; 32]` takes its input by value (the ethers-core form: output zeroed
  first, input dropped inside), and `keccak256_vec` is a second `keccak256::<Vec<u8>>` call site.
- Build: rustc 1.95.0, thin LTO, overflow checks, jemalloc global allocator, `codegen-units = 256` for the harness
  package only (dependencies at the default), linked with `--emit-relocs --no-relax`. `Cargo.lock` is offline.

## What the build settings do (inferences from development builds, not separate evidence)
- The payload-before-free, tag-after-free order needs the hash to take the `Vec` by value and a second call site of
  `keccak256::<Vec<u8>>` in the module; with either missing, rustc stores the payload after the free (not equal).
- tiny-keccak calls go through the GOT, as in #115, only when the dependencies keep the default codegen-unit count.
- The second reader and the address-taken glue keep `format_err` and the `io::Error` glue generic, as in `0x15022a0`.

## Checks (`verify.py`, raw output in `offline.log`)
- `--double-build --write`: two clean builds give identical bodies; the window compares relocation-qualified
  (`byte_progress.compare`) and is one FDE; the placed body equals #115.
- Direct callee: the compiled closure `base::read_file_to_bytes::{{closure}}` (115 bytes) compares
  relocation-qualified with `0x15022a0`. `_Unwind_Resume` is a PLT stub.
- Negative controls: a bit flip, a moved relocation, a shifted start, a wrong relocation kind and a truncation are rejected.
- `--self-test` rebuilds `placed.bin` and `records.json` from `bodies.bin` without cargo.

## Not claimed / unknown
- The window `0x15022a0` itself is already registered (`node115-fde-twin-15022a0`, foundation). Its label calls it a
  twin of the `ensure_dirs` diagnostic `0x1500b90`; the code has the same shape but formats `read_file_to_bytes`.
  This packet does not re-register it; the label is left for the foundation owners.
- The real names of the hash helper and of `0x15b8b50`, and which other `keccak256::<Vec<u8>>` user exists in #115.
