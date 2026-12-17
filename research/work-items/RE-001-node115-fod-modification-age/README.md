# RE-001: Ordinary file and directory modification age

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`. Addresses are ELF VAs.

This replaces no existing behavior: the base's `fodname` helper only formats
a date/hour path and has no modification-age operation. The source now exposes
the read-only age operation from its existing foundation crate. It obtains
real modification times, preserves the native distinction between metadata
and future-timestamp errors, and returns the age in seconds with only whole
microseconds from the subsecond duration.

| Observation | Binding |
| --- | --- |
| Direct vs recursive variant | The tag comparison at `0x1567c21`; a non-1 tag calls `0x1505b70` through slot `0x64e0a50` at `0x1567ebc`. Tag 1 calls the listing helper `0x1501f40` at `0x1567c4b`. |
| Recursive listing includes the root | The helper first checks the supplied directory, then joins the exact command tokens `find` and its supplied path (`0x1501f6b..0x1501fa6`), reads output at `0x1501ff6`, and feeds the LF-delimited output to `0x15b57a0` at `0x1502084`. Default `find` includes its starting path and recurses through real directories. The result is consumed by walking the ordered tree in the owner. |
| Shared age callback and fallback | Directory rows use the same callback, via slot `0x64e0a50` loaded at `0x1567c93`. The error tag is checked at `0x1567e6e` and `0x1568067`. The first success seeds the result, then the comparisons at `0x156809c` and `0x15680a6` keep the lower value and the existing value on a tie. A missing, empty or wholly unsuccessful listing reaches own-path age at `0x1567eda`. |
| Time and errors | Metadata call `0x1505b8d -> [0x64e0930] -> 0x5c9c810` reaches the `stat64` fallback and the age path reads the modification-time pair. `0x1505bbb` supplies clock ID zero to the helper reaching `clock_gettime`. `0x1505be7 -> 0x5c84210` computes the time difference. The negative delta route reaches the literal `fod_age could not convert file mtime to SystemDuration` at `0x448ac7`; a metadata error separately branches at `0x1505b98`. |
| Truncation before floating point | Multiply/shift at `0x1505c1f..0x1505c29` computes whole microseconds from normalized fractional nanoseconds; `0x1505c32` divides by the exact constant 1,000,000.0. The verifier proves all normalized nanoseconds by checking both endpoints in each monotone bucket. |
| A real caller consumes the age | `0x1566de0 -> [0x64e1250] -> 0x1567c10`; error tag branches at `0x1566dee`, and a success takes a separate continuation only for strict `age > threshold` at `0x1566dfd..0x1566e03`. The consumer outside the interval is not implemented or executed. |

The source uses `fs::metadata`, `SystemTime`, and a local recursive listing.
Like ordinary `find` it does not recurse through a symbolic link, although an
individual age samples the link target as `stat64` would. The native shell
and pathname parsing, partial listings on concurrent mutation, diagnostics,
filesystem/calendar extremes, ABI, and actions after selection are outside
the claim. The system-clock API samples each successful metadata read; a
separate fixed-clock API allows repeatable comparisons of real stored mtimes.
This is a bounded foundation entry point, not a cleanup task or integrated
scheduler. The original code never ran.

## Reproduce

```sh
python3 -B research/work-items/RE-001-node115-fod-modification-age/verify.py
python3 -B research/work-items/RE-001-node115-fod-modification-age/reference.py
cargo test --locked --offline --manifest-path src/node115-base/Cargo.toml
cargo test --locked --offline --release --manifest-path src/node115-base/Cargo.toml --test fod_age
```

The Rust tests use disposable files whose modification times differ from
creation time, a fixed clock witness that exposes submicrosecond truncation,
future and missing paths, the root of a recursively listed tree, nested
members, and directory/broken links. The independent Python reference
creates a real temporary tree, obtains its members from host `find`
(without a shell) and compares POSIX metadata in integer nanoseconds. It
does not run the capture or cleanup code.

Separate open and closed GitHub searches for FodName, fod_age, leaf/owner
addresses and mtime found no matching open work; closed
[#4066](https://github.com/lalalune/hyperliquid-source/pull/4066)
covers the #115 Location and listing call edge only.
[#360](https://github.com/lalalune/hyperliquid-source/pull/360)
covers a #94 age reduction with an opaque callback;
[#808](https://github.com/lalalune/hyperliquid-source/pull/808) is also #94.
This contribution supplies the #115 modification-time leaf with real
offline boundary tests. No full component gate changes.
