# RE-002 #3906: JSON map key read as a date 0x2c7f890 (422 B)

- Target: `artifacts/node/115/hl-node`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed).
- Window: `0x2c7f890..0x2c7fa36`, a complete `.eh_frame` FDE. Component: foundation.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), opt-level 3, overflow checks, v0 mangling, ThinLTO, 4 codegen units; chrono 0.4.38,
  serde_core 1.0.229 and serde_json 1.0.154 from `src/*/vendor`.

## Result

| Window | Bytes | Raw equal | Relocation fields | Other differences |
|---|---:|---:|---:|---:|
| `0x2c7f890` | 422/422 | 391 | 8 (32 B) | 0 |

The function reads a JSON object key as a string and parses it as a date (year, month, day). It is `Deserialize::deserialize` of a wrapper
around `chrono::NaiveDate` for the serde_json map key reader, with the chrono visitor inlined. The body is unlinked; the destination of
every field was read from #115 and is not placed. Text operands are compared; fields marked `unchecked_data` in `records.json` are only read.

## Finding

- The key type is a wrapper of its own around the date. With `NaiveDate` itself as the key (source control `neg_plain_key`) the same
  function has 117 B, because the parsing stays in a function of the date type.
- The number of codegen units of the crate decides whether the chrono visitor is inlined here. In our probes 3 and 4 units gave these bytes;
  1, 2, 5 and 6 did not. This is a property of the small harness and says nothing about the units of #115.

## Not established

The name and the owner of the key type and of the map. The value type here (`u64`) is a stand-in and does not reach these bytes. No gate changes.

## Reproduce

    p=research/work-items/RE-002-node115-json-date-key
    python3 -B $p/verify.py --self-test --rebuild        (about two minutes, about 100 MB in the temporary folder)
    python3 -B tools/run_tests.py --only tests/test_json_date_key_115.py

`--self-test` rejects 8 one-bit changes and one shifted relocation, and checks the direct call destinations. `--rebuild` makes two builds,
each under an empty `CARGO_HOME`, and requires identical output and a failing source control. `offline.log` is one run.
