# RE-006 #3911 · The rate-bucket constructor passes its loader as a function value

- Component: `transport`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing built is run.
- Claim: observation for the bytes, inference for the source. No registry entry and no gate changes.

## Question

The source of `0x4784130` in [rate-buckets-new](../RE-012-i3911-rate-buckets-new-4784130/README.md) gives the 1559 bytes of #115,
but one field has the wrong value: at +528 #115 passes the caller Location `core/src/ops/function.rs` 250:5, the build its
own `src/main.rs`. Two packets left that field open
([rate-window-placement](../RE-006-i3911-transport-dec24-rate-window-placement/README.md),
[transport-relocations-final](../RE-012-i3911-transport-relocations-final/README.md)). Which spelling has both the code and the
Location?

## Result

This one: a helper without arguments, `#[inline]` and `#[track_caller]`, that is called through a function value.

```rust
#[inline]
#[track_caller]
fn alert_tracker() -> Source {
    open_tracker(Spec { path: alert_config_path(), create: true })
}
...
source: true.then(alert_tracker),
```

Code outside relocation fields, FDE, CIE, personality and exception table equal #115 ([records.json](records.json),
[results.tsv](results.tsv)), and the Location at +528 is the same file, line and column ([location.json](location.json)).

`FnOnce::call_once` in `function.rs` is the caller that a `#[track_caller]` function sees when it is passed as a value. The
Location goes through the helper to the loader. The other spellings ([spellings.tsv](spellings.tsv)):

| Spelling | Bytes | Code | Caller Location |
| --- | ---: | --- | --- |
| **`true.then(alert_tracker)`** | 1559 | equal | `function.rs` 250:5 |
| `open_tracker(spec)`, the source packet | 1559 | equal | `main.rs` |
| helper without `#[inline]` | 1536 | different | `function.rs` 250:5 |
| helper called directly | 1559 | equal | `main.rs` |
| `Some(spec).map(open_tracker)` | 1568 | different | `function.rs` 250:5 |
| `apply(open_tracker, spec)` | 1568 | different | `function.rs` 250:5 |
| `with_spec(open_tracker)`, `#[inline]` | 1536 | different | `function.rs` 250:5 |
| `with_spec(open_tracker)`, `#[inline(always)]` | 1559 | equal | `function.rs` 250:5 |

The size depends on where the path string is built. #115 builds it in a temporary and moves it into the argument. A helper
that LLVM optimizes before it is inlined loses that move. An argument passed through a generic helper gets a second copy.

## Limits

- The last row fits as well, so #115 does not decide between a helper that is passed and a helper that takes the loader.
  `true.then` stands for any caller that calls the value once. What they share, a tracked function called as a value, is
  what the Location shows.
- Names, the `Spec` type and the `report` crate are the stand-ins of the source packet.
- Only +528 is new. The other 47 fields are as in the packets above; most of them were read from #115 there.

## For the owners of the shard

`re-012-i3911-rate-buckets-new-4784130.json` is not changed here. The reason in `contradicted.json` of transport-relocations-final
no longer holds with this source: the field at +528 can be filled, and `0x4784130` is then equal in every byte.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-rate-buckets-call-once
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # the chosen spelling twice, about a minute
    python3 -B $p/verify.py --spellings             # all eight once, some minutes
    python3 -m unittest tests/test_transport_4of4_dec24_rate_buckets_call_once_115.py

[offline.log](offline.log) is the output of the second command.
