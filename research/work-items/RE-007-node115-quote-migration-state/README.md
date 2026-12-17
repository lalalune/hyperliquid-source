# Selected quote-token migration state boundary

HL115-090 / HL115-091, RE-007. Linux x86-64 release 115 ELF SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`; base `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`. [#4549](https://github.com/lalalune/hyperliquid-source/pull/4549) covers the action-name matcher. [#6026](https://github.com/lalalune/hyperliquid-source/pull/6026) already covers a different dispatcher that writes disabled-state 2 or 0. The [disableDex writer](../RE-007-node115-hip3-disabled-state-writer/README.md) establishes the zero-to-one change and the serializer coordinate chain. This contribution implements the raw-3 writer used by the selected quote migration after normal parent admission. The joined fields are part of the existing typed HIP-3 state in the registry.

## Caller, write and outcome

Parent 0x2c47660 uses the prior action matcher's raw index 16 for `migrateDexQuoteToken`. The relative table at 0x60a800 routes it to selector 0x15, and 0x60a848 routes it to 0x2c4892d. The retained length and lookup success edges reach 0x2c4ad33. 0x2c4adad calls 0x2c44c50 with the existing state owner and selected index; the caller tests for result word 0x1a2 on return.

The callee checks the index against owner+0x7d0 and forms row D from the array at +0x7c8 plus index*0x510. D+0x378 identifies the selected HIP-3 arm. At 0x2c44cfb..d07 it saves byte D+0x468 then writes 3 there. The next row lookup checks the independent byte at D+0x469. On a pre-set marker, the 0x156 result takes the common restoration route. At 0x2c44ea0..f01 this route rechecks the index and HIP-3 variant, then puts the saved byte back. On an ordinary operation failure entering this same continuation the downstream tag/payload is forwarded. On the selected success at 0x2c45c46 the helper writes 0x1a2 and returns directly. The return block has no restoring store. This establishes what these paths write directly; mutations by opaque nested helpers are outside the claim. The same save, distinct flag test, restore, and direct success appear in both indexed copies at 0x55a72e0 and 0x55a8820.

With a stable HIP-3 row the existing serializer visits 0x510-byte clearinghouse rows, takes D+0x378 then +0xd0, and reads +0x20 for the disabled tag. Its table entry 3 points to a one-byte lowercase `m` string at 0x449de16. At +0x21 it reads the separate boolean `m`. Thus the staged `disabled_state = "m"` can coexist with `m = false`. This is a serialization observation if the state is read at that point; no durable checkpoint, live transaction, or publication of that intermediate state is claimed.

The source method takes a typed stable row after admission. Its callback supplies the real operation's normal success or error. The callback can read the complete staged row and update the other three fields through mutable accessors. The two control fields are read-only through this view. This API contract protects the selected stable-row boundary without introducing additional restoration stores or claiming the behavior of opaque native nested helpers. It preserves unrelated state updates on error, matching the single observed restoration store. Out-of-range/replaced rows, nonreturning helpers and the internals of token migration are outside this scope.

## Reproduce offline

From the repository root with the pinned ELF, Python 3.12, Capstone 5.0.7, a Python MessagePack reader, and Rust 1.95:

```sh
python3.12 research/work-items/RE-007-node115-quote-migration-state/verify.py
python3.12 research/work-items/RE-007-node115-quote-migration-state/check_wire.py
cargo test --locked --offline --manifest-path src/dex-registry/Cargo.toml
```

The independent MessagePack reader checks the complete logical before/during/after records in compact and named modes over all four starting tags, both marker bits, and either downstream outcome. The entered cases include an unrelated counter change; a field-only restore is distinguishable from rolling the entire record back. Source-owned fixtures and static instruction reads only.

Two compile-fail tests ensure an operation cannot replace the staged disabled-state tag on success or change the independent marker on an error path.
