# RE-006 #3911 · Unwind records of 0x2b698f0 and 0x480c6f0

- Component: `transport`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run. Nothing built is run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux.
- Claim: observation. No code window is registered and no gate changes.

## Question

[The inventory of transport](../RE-012-i3911-transport-binary-inventory/README.md) has two functions that the registry gives another owner or a
library tag, so the [identity ledger](../RE-006-node115-transport-4of4-dec24-identity-ledger/README.md) does not list them. Are their unwind records equal too?

## Result

Both are ([records.json](records.json), [results.tsv](results.tsv)): 621 code bytes, 104 FDE bytes and 43 exception table bytes.

| Window | Bytes | Function | Source |
| --- | ---: | --- | --- |
| 0x2b698f0 | 497 | poll of tokio's `timeout` around `Stream::read_exact` | `timed` of [tcp-stream-polls](../RE-012-node115-tcp-stream-polls/) |
| 0x480c6f0 | 124 | derived `visit_seq` of `AlertConfig` | [wave 11](../RE-006-node115-transport-4of4-dec24-raw-equal-wave11/README.md) |

0x2b698f0 had no comparison before. 0x480c6f0 had one, in `RE-002-node115-unwind-comparison`; this one gives the same record from the build
that names the type. [harness/tcp-timed](harness/tcp-timed/Cargo.toml) compiles the unchanged source of the earlier packet with the vendored crates
of this repository. The checks and the ten corruption controls are those of
[closure.py](../RE-006-node115-transport-unwind-closure-dec24/closure.py).

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-unwind-wave6
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # two harnesses twice, under a minute
    python3 -m unittest tests/test_transport_4of4_dec24_unwind_wave6_115.py

[offline.log](offline.log) is the output of the second command.
