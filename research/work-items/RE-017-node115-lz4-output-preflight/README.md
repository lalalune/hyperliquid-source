# RE-017: Local checkpoint LZ4 output preflight

Target: Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`. Addresses are ELF VAs.

The startup LZ4 stage does not simply run a compressor on the proposed
output. It removes an existing **regular** output before it constructs
the command. A cleanup error aborts the attempt. An existing directory
is not removed. After that preflight, only a successful command publishes
the computed name as the functional return value. This matters on
retries: default LZ4 refuses to overwrite the stale regular output in
the noninteractive local reference, without the native preparation step.

| Observation | Native binding |
| --- | --- |
| Reject already-compressed input | The length and exact lowercase suffix test `0x1505fb7..0x1505fc5` branches to the error path before any output processing. |
| Suffix is appended to the whole input | The formatter has two consecutive arguments at `0x433517`, the original input and record `0x63fc120 -> 0x459e84` containing `.lz4`. |
| Preexisting regular destination selects unlink | At `0x150602b`, the new path is passed through `0x64e0a28 -> 0x1502b80`. The helper calls `0x1500d20`, whose mode mask `0xf000` and comparison `0x8000` select the regular-file arm. A false result skips unlink. The short-path arm calls relocated `unlink` at `0x1502c0e`; its `-1` branch returns an error. |
| Error precedes command setup | `0x1506031..0x150603d` tests the cleanup result. Tag 1 returns through `0x15060e4` before constructing arguments; only the other branch enters setup at `0x1506042`. |
| Effective CLI options | The template at `0x44c618` starts `lz4 -q -9 ` and takes optional `--rm` and the two paths. The paths are individually converted for the shell before the format call. Direct argument construction does not retain the shell quotes. |
| Return name only after success | `0x15062bf` calls the command wrapper. A nonzero result at `0x15062e5` emits the sentinel and discards the generated name. The zero branch reads its stored length and copies its pointer and allocation word to the result at `0x15062f6..0x150630a`. |

The source is read-only: it exposes a pending-cleanup state when appropriate,
accepts the caller's unlink result, builds a command only on the ready state,
and maps process status to the resulting name. It does not remove any file
or run LZ4 by itself. CLI interpretation is bounded to ordinary file paths,
not arbitrary original shell syntax, command options represented as names,
special nodes, races, long-path cleanup equivalence, or the native error ABI.
The reported experiments use only disposable synthetic files and do not use
the source-removal option. No retries, transfer, cloud or production caller
are implemented or executed.

[PR #4151](https://github.com/lalalune/hyperliquid-source/pull/4151) already
covers the selected command recipe, naming, and retry schedule;
[PR #7658](https://github.com/lalalune/hyperliquid-source/pull/7658)
binds the same regular-file cleanup helper on the tar completion path.
This scope newly binds the **pre-command unlink gate and abort** at the
local LZ4 site, plus result publication, with actual on-disk consequence.
[PR #4152](https://github.com/lalalune/hyperliquid-source/pull/4152) covers
the subsequent transfer, not this work. Open and closed PR searches for
`zip_inner`, `150602b`, `checkpoint compression` and `lz4 existing output`
found no competing #115 local preflight implementation. #855 is #94.

## Reproduce

```sh
python3 -B research/work-items/RE-017-node115-lz4-output-preflight/verify.py
python3 -B research/work-items/RE-017-node115-lz4-output-preflight/reference.py lz4
cargo test --locked --offline --manifest-path src/node115-abci/Cargo.toml --test checkpoint_compression
cargo test --locked --offline --manifest-path src/node115-abci/Cargo.toml --test checkpoint_compression -- --ignored --nocapture
```

The ignored Rust test explicitly runs host LZ4 on files it created in a
temporary directory. It consumes the real Rust types and command, verifies
145,000 bytes by independent decompression, confirms the stale-file control
and verifies that a directory remains in place when LZ4 fails. The separate
host replay additionally sets an ordinary directory permission to force a
real unlink failure (run as an ordinary non-root account); it restores its
temporary directory mode before cleanup. No captured instructions ran.
