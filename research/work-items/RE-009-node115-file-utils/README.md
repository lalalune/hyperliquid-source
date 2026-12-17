# Node #115: six `base::fu` file-utility functions matched from Rust source

`base/src/fu.rs` reconstructs the file helpers of the `base` crate that sit together at
0x14ff000-0x1504330. Built with rustc 1.95.0 (ThinLTO, 256 codegen units, overflow checks), six
functions have the same length as #115 and equal every byte outside relocation fields:

| function | #115 range | bytes | relocations bound |
|---|---|---|---|
| `find` | 0x1501f40-0x15020f0 | 432 | 7/9 |
| `remove_file_if_exists` | 0x1502b80-0x1502d92 | 530 | 20/27 |
| `read_typed` for a 24-byte map type (contract address overlay) | 0x1503330-0x150366e | 830 | 19/24 |
| `read_typed` for a newtype struct over `Vec<String>` (bug alert acks) | 0x1503670-0x15039d5 | 869 | 20/25 |
| `read_typed` serde_json error closure | 0x15041b0-0x1504276 | 198 | 12/12 |
| `read_typed` MessagePack error closure | 0x1504280-0x1504323 | 163 | 9/10 |

`rebuilt.bin` holds the compiled objects with their relocation fields unfilled. `match.py` reads each
destination in the target and compares it with the registered window, dynamic symbol or constant that
the symbol in the rebuilt object calls for. The 20 unbound fields are listed by `match.py --verify`.

The first four are registered as `node115-fp-file-utils-*` windows. The two closures were already
registered as exact copies (`node115-xcopy-15041b0`, `node115-xcopy-1504280`); this packet adds their
source but no coverage.

## What the code does

- `find` returns an empty set for a missing directory, otherwise runs `find <dir>` through the shell
  wrapper, splits the output on `\n` and collects a `BTreeSet<String>`. Every error becomes an empty set.
- `remove_file_if_exists` returns whether the file existed. A failed removal is an error only if the
  file is still there afterwards; the message goes through the 10,000 byte limited display.
- `read_typed` expands `~/`, rejects a missing file, then picks the format from the extension:
  `.rmp` (any case) is MessagePack with a depth limit of 32, anything else is JSON.

## Limits

- Names other than those in error messages (`remove_file_if_exists`, `file_n_lines`, `ensure_dirs`)
  are chosen here. So are the type names; the two `read_typed` types are stand-ins with the observed
  layout and visitor name.
- `fu.rs` also has functions that do **not** match yet and are not registered: `file_n_lines`
  (1093 B against 1083 B, one block placed differently) and `tmp_path` (948 B against 915 B, stack
  slots paired differently). `shell.rs`, `static_config.rs`, `build_mode.rs` and `others.rs` are
  support code for the build and are not claimed.
- `controls.py` rebuilds with one source edit at a time. Inlining the MessagePack helper, returning the
  closure result without `?`, an unlimited "missing file" error, `lines()` in `find` and dropping the
  build-mode access in `remove_file_if_exists` each break the match. Inlining the extension test does
  not, so the existence of `is_rmp` as a separate function is not shown.

## Reproduce

    ./build.sh OUT                 # prints OUT/release/deps
    python3 match.py --object OUT/release/deps
    python3 match.py --verify      # no build needed
    python3 controls.py SCRATCH

`offline.log` is the recorded output of these commands.
