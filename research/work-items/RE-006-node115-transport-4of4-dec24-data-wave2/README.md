# RE-006 #3911 · Data named by transport functions, wave 2

- Component: `transport`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing built is run.
- Claim: observation. Data windows are registered; no code window and no gate changes.

## Result

62 items of `.rodata` and `.data.rel.ro`, 1,589 bytes, equal #115 ([records.json](records.json),
[compiled.bin](compiled.bin)):

| Kind | Items | Bytes |
| --- | ---: | ---: |
| strings, format pieces and constants | 30 | 389 |
| jump tables | 5 | 464 |
| pointer items (vtables, panic locations) | 27 | 736 |

They are registered in `research/data-windows/fp-transport-4of4-dec24-data-wave2.json`. No earlier data window covers
any of them. The checker is `data.py` of `RE-006-node115-transport-4of4-dec24-data-wave1`; its README has the method.

## Harnesses

All are registry-free roots under [harness](harness), except `client-polls`, which is the source of
`RE-006-i3911-transport-dec24-tcp-client-polls`.

| Harness | Windows | Source |
| --- | --- | --- |
| `greeting-debug` | ten `Debug` formatters of `TcpGreeting`, `TcpId` and `BroadcastGroup` | `src/net-utils` |
| `lz4-decoder` | 0x477f8c0 | `RE-012-i3911-lz4-error-and-limited-display`, plus sort users that set the unit layout |
| `alert-decoder` | 0x477ad40 | `RE-012-i3911-alert-decoder` |
| `body`, `timed` | 0x5ab5be0, 0x2b7a290 | `RE-012-node115-tcp-write-polls` |
| `client-polls` | 0x5ab2680, 0x5ab2e60 | as above |

## Panic locations of vendored crates

The panic locations in #115 name vendored files as `/home/ubuntu/hl/code_Mainnet/z_vendor/<crate>/src/...`.
[verify.py](verify.py) compiles each vendored crate under that folder with `--remap-path-prefix`. The folder is read
from the strings of #115 and is an input. The file, line and column of each location come from the compiler. The
14 locations of the decoder (`sink.rs`, `decompress_safe.rs`) are equal this way.

## Version of lz4_flex

- The six `compress.rs` locations that the two write polls name in #115 are at lines 629, 680 and 682. Those lines fit
  0.11.4 to 0.11.7, whose `compress.rs` files are identical, and not 0.14.0, which has the statements at 606, 658 and 660.
- The decoder is built here with 0.11.6. `decompress_safe.rs` differs between 0.11.5 and 0.11.6; 0.11.4, 0.11.5 and
  0.11.7 were not built.
- The two write polls match with 0.14.0, the version of the earlier packet, and not with 0.11.6: there the compiler
  drops an empty-dictionary argument that #115 passes, and the functions are 16 and 32 bytes shorter. One to 32 codegen
  units for `lz4_flex` or 2 to 16 for the calling crate do not change that. The reason is open.
- So `body` and `timed` use 0.14.0, which is not the version of #115. Their items here do not depend on the version's
  line numbers, and their six `compress.rs` locations are not claimed.

`harness/vendor` holds the two published releases (MIT): `Cargo.toml`, `LICENSE` and `src`, unmodified.

## Attribution

19 items are tagged `vendored-crates`: 14 locations and two error vtables of lz4_flex, two vtables of serde's visitors
and the unreachable text in the JSON decoder. One is `rust-core`. The other 42 carry no dependency tag.

## Limits

- Data named only by the two frame-read polls 0x2b788e0 and 0x5ab4390 needs their extent mismatch closed first.
- Transport functions still name unregistered data. Equal data does not complete any `4/4` pillar by itself.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-data-wave2
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # 6 harnesses twice, about one minute
    python3 -m unittest tests/test_transport_4of4_dec24_data_wave2_115.py

[offline.log](offline.log) is the output of the second command.
