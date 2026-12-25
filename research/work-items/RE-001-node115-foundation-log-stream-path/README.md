# RE-001 · Per-level log stream path 0x15ae430

Foundation utilities, #3906. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Component: foundation. Claim status: two compiled matches, one attribution correction, no gate change.

## Result

| FDE | Bytes | Source | Outside relocation fields |
| --- | ---: | --- | --- |
| `0x15ae430..0x15ae5ae` | 382 | [`log_path::stream_path`](../../../src/node115-base/src/log_path.rs) | equal |
| `0x16035e0..0x160361a` | 58 | [`<LogLevel as Display>::fmt`](../../../src/node115-base/src/log_path.rs) | equal |

`0x15ae430` picks the file of one log stream. When `LogSettings::custom_dir` is present the result is
`<custom_dir>/<level in lowercase>/<YYYYMMDD>` and the configured filename is dropped. When it is absent
the filename moves to the result unchanged, present or not. The level directories are
`error`, `warn`, `info` and `debug`.

## Observations

[verify.py](verify.py) re-derives these from the target bytes ([static.log](static.log)).

- The only direct callers are `0x15a3f5f`, `0x15a401e`, `0x15a4263` and `0x15a431c` in the
  `base/src/log/handle.rs` builder `0x15a3b90`. Its first argument is the settings field at `+0x30`
  (`custom_dir`), or 0 when that capacity word is `1 << 63`.
- The templates are one bare argument, then three arguments joined by `/`. The operands reach
  `0x16035e0`, `format_inner`, `str::to_lowercase`, the String formatter and the `%Y%m%d` day formatter `0x150ce90`.
- `0x16035e0` formats through `0x15eadd0`, whose name table reads Error, Warn, Info, Debug.

## Corrections

- `0x16035e0` was registered from a const-oid `ObjectIdentifier` Debug body, a 58-byte wrapper that every
  `write!(f, "{:?}", self)` compiles to. Its callee and callers show it is the `LogLevel` Display. The old window
  is replaced and the bytes are no longer tagged as a vendored crate. The older census keeps its record.
- `0x15eadd0` is a body twin of `<&Crate as Debug>` `0x1534270`, and its label named the 13 crates. Its two
  data operands select the four level names, as RE-015-node115-pointer-formatter found. Only the label changes here.

## Inferences and limits

- [forms.py](forms.py) compiles two other source forms, a `match` and the level name used inline. Both give 377 bytes
  and are rejected ([forms.log](forms.log)). The accepted `map_or` form is not shown to be unique. A `match` that calls an
  inlined helper gave the same stack slots and differed only in the unwind drop, which depends on the build device below.
- Build device: the three source files compile in a small crate with four codegen units. With 1, 2, 3, 5 or 6 units the
  function has 372 or 377 bytes. At four units `drop_in_place::<String>` shares the unit of `log_path`, and the unwind
  drop takes the target form at `0x15ae58d`.
- Our `Day` formatter in this build has 184 bytes against 189 at `0x150ce90`; that function has its own matched window.
  All other sized callees agree. Function and field names are inferences except those the target spells out.
- The builder `0x15a3b90` (10,617 bytes) stays unmatched. `stream_paths` in the crate models only its two uses of
  this function, not its order of operations or appenders.

## Reproduce

Rust 1.95.0, Python 3 with Capstone 5, offline. The captured node is only read.

```sh
P=research/work-items/RE-001-node115-foundation-log-stream-path
python3 -B $P/verify.py
python3 -B $P/rebuild.py                          # replay the stored bodies and five negative controls
python3 -B $P/rebuild.py --build work/lsp-build   # new directory; rebuild and compare with the stored result
python3 -B $P/forms.py work/lsp-forms             # new directory
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml log_path
python3 -m unittest tests.test_foundation_log_stream_path_115
```
