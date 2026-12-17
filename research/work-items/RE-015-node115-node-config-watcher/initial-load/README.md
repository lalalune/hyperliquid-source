# RE-015 · Initial load of the node and firewall configuration watchers

Issue #3909. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## From metadata to first check

The constructors at `0x2c7ee90` and `0x2c7f100` share the order of operations
below. The [parent packet](../README.md) ties these extents to their eight
direct calls. [Selected disassembly](instructions.log) starts at the metadata
call in each constructor and stops at the success join.

| Observation | Node configuration | Firewall |
| --- | --- | --- |
| Modification time via GOT 0x64e0a10 | 0x2c7ef06 | 0x2c7f199 |
| Non-error edge saves all 12 timestamp bytes | 0x2c7ef33 | 0x2c7f1c6 |
| Loader taking the caller Location in RCX | 0x2c7ef53 | 0x2c7f1e2 |
| Loader error discriminator | negation overflow at 0x2c7ef65 | i64::MIN + 1 at 0x2c7f1ff |
| Build-mode state read after loader success | 0x2c7efb5 | 0x2c7f238 |
| Five seconds as f64 and no prior check | 0x2c7eff1–0x2c7efff | 0x2c7f26c–0x2c7f27a |
| Previous error cleared | 0x2c7f006 | 0x2c7f281 |
| Saved timestamp stored | +0x70 | +0x58 |

On either error edge the caller receives the error without a watcher.
The old epoch/default constructor has no initial read. The new
`TrackedFile::load_config` accepts a resolved path and a caller-supplied
decoder. A successful read preserves the pre-decode stamp. If the file
changes during decoding, the very first poll can therefore observe it.
The test changes the stamp in the decoder, exercises the exact 5000 ms
boundary, then permits another read at 5001 ms.

The decoder can capture its caller context. Path formatting, concrete
value types, parser internals, layout equivalence and startup wiring are
outside this result. The existing negative binary comparisons remain open.

## Offline replay

```sh
python3 -B -m unittest -v tests/test_constants_node_config_watcher_115.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml --test file_mod_time
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml
```

[Results](offline.log) include a clean copy followed by five single
mutations of the constructor. Reproduce each with the focused command
above and the filter `config_`. Reverse the metadata and decode calls,
replace the saved stamp with the epoch, change the interval to four or
six seconds, or tick the check gate with the saved stamp before returning.
All five variants fail assertions. The test harness only uses temporary
fixture files. No captured instructions are executed.
