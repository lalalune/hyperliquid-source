# RE-012 #11361 · From a usage entry to the userRateLimit budget

Info-api / fees / hl-node, Linux x86-64 #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base `2c805381113feb492106d1a1f7125d14f4204835`.
Static observation on synthetic memory. No native node execution.

## Reproduce

From repository root with Python 3.12.3 and Capstone 5.0.7 on Linux x86-64

```sh
p=research/work-items/RE-012-i11361-user-rate-limit-fields/budget-row-readback
python3 -B "$p/readback.py" | diff -u "$p/readback.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: [readback.log](readback.log) records all 26 inputs, raw
44-byte results, helper events, step counts, exact ELF VA FDE bounds,
relative relocations and the union of visited instructions with hex.
The four in-memory corruptions of row bias, reserve offset, cap base and
DEX field displacement all fail the output comparison.

Proof of change: the [parent](../README.md) stopped at the usage reader
call. The [fees comparison](../../RE-004-node115-open-order-cap/README.md)
already covers the budget body. Here tools/x86_115.py follows the direct
call at 0x2b919bd into 0x2a8a600 and returns to compute the actual words.
For exchange +0x14e8 equal to one, the 16+4 bytes at entry +0x48 match
the request. The returned pointer is entry +8, making the two counters
entry +0x10 and +0x30. Each single-byte mismatch and the empty collection
instead use the default. With a null auxiliary tree, the hit also preserves
the later synthetic timestamp at entry +0x38 in output +0x20..+0x2b.

Runtime logs: the first row of readback.log joins fold 98 with DEX
values 1, missing, 2 across stride 0x510. It produces 101, 42, 10001, 0.
Row five visits both overflow calls, first 0x2b91abd and then 0x2b91d89.
Saturation here assumes the reporting helper returns.

## Implementation and comparison

The first four words support the charged and reserved interpretation in
src/hl-node/src/user_rate_limit.rs. Engine::user_rate_limit_json currently
supplies zero reserve and only Main volume. Nonzero reserve and multiple
DEX cases characterize the target beyond that engine scope. No compiler
comparison, normalization, new registration or gate requested.

## Results and limitations

Volume fold 0x2a8b0a0 and DEX lookup 0x4716be0 check their input
addresses and return fixture values or pointers. Lazy default rows and
flags are modeled as initialized zeros. Hash lookup for longer maps,
initialization, actual volume provenance and synchronized persistence
remain open. Next follow the timed closure through conversion and compare
its projected words with the Rust handler.
