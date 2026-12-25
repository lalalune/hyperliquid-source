# RE-012 #3911: registry rows of the last six open transport functions

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and
never run. No gate, owner or library tag changes.

## Question

[The binary inventory](../RE-012-i3911-transport-binary-inventory/README.md) listed six transport functions with a registered body that was not
raw-equal. Another author has since landed equal bodies for them without changing the registry. Do these bodies hold, and which
of their fields are read from #115?

## Result

All six are raw-equal, 2,475 bytes. The registry rows now name these bodies; main's rows are kept in `prior_candidate`.

| Window | Bytes | Source | Body from | Fields | Read from #115 |
| --- | ---: | --- | --- | ---: | --- |
| `0x50df4c0` | 198 | JSON error closure of the state writer, `savep {path}: {err}` | [wave 7](../RE-006-node115-transport-4of4-dec24-raw-equal-wave7/README.md) | 12 | none |
| `0x4773ef0` | 198 | same | [wave 9](../RE-006-node115-transport-4of4-dec24-raw-equal-wave9/README.md) | 12 | none |
| `0x1505980` | 198 | same | [wave 10](../RE-006-node115-transport-4of4-dec24-raw-equal-wave10/README.md) | 12 | none |
| `0x17409d0` | 198 | same | wave 10 | 12 | none |
| `0x4784130` | 1,559 | IP `RateBuckets` constructor | wave 10 | 48 | **3**: +37, +400, +846 |
| `0x480c6f0` | 124 | derived `visit_seq` of `AlertConfig` | [wave 11](../RE-006-node115-transport-4of4-dec24-raw-equal-wave11/README.md) | 5 | none |

The sources, builds and placements are the work of the author of those four packets; their logs show that each source was compiled twice with plain
rustc 1.95.0. Nothing was compiled for this packet. Of the 101 fields 98 are placed by rules and 3 are read.

Before, the four closures were registered with the wrong instance: the error closure of a reader, `serde_json::from_str: `.
`0x4784130` lacked the caller Location at +528, and `0x480c6f0` had the body of a stand-in struct with five open fields.

## Second derivation

[verify.py](verify.py) compares each stored compiled body with #115 outside its fields, fills it with the stored destinations and compares all
bytes. It also derives 54 of the 101 destinations again, by rules other than those of the four packets where possible, with the six windows
blanked. All 54 agree.

- **The four closures, 48 fields.** The writer has a second closure, for MessagePack, outside the six windows. One writer that calls both is
  checked. The `&str` formatter, `format_err` and the drop of `io::Error` are where that closure reaches them. This settles which copy
  of each is meant, which wave 10 had inferred from the nearest other user. The message occurs once in #115. GOT slots come from the
  registered function of the name. The drop of `serde_json::Error` is the nearest copy of the one that a reader closure calls.
- **`0x4784130+528`.** Of the three copies of the Location `function.rs` 250:5, the one next to the function's other `.data.rel.ro` constants. Wave 10 uses the
  same idea, so this is no independent support.
- **`0x480c6f0`, five fields.** As in `0x480fac0`, the nearest function with the same code, and the text `struct AlertConfig with 1 element` by content.

The other 47 fields of `0x4784130` are checked only for their value in #115.

## Limits

- For the three read fields the packet of wave 10 checks only the code of the destination. Which copy is meant is taken from #115.
- "Nearest" rules are heuristics. Those here were chosen when the values were known.
- At +109 three windows have `lea rdi, [r14 + 8]` and `0x50df4c0` has `mov`. The waves have a compiled body for each form. The
  [reader packet](../RE-012-node115-ip-config-reader/README.md) explains the same difference for the closures of the reader.
- Unwind records are not compared here. The [identity ledger](../RE-006-node115-transport-4of4-dec24-identity-ledger/README.md) names the packet that did it for
  the first five. For `0x480c6f0` only the extent is checked, against its FDE.

## Reproduce

```sh
python3 -B research/work-items/RE-012-i3911-transport-last-six-rows/verify.py --check --self-test    # no compiler, seconds
python3 -m unittest tests.test_transport_last_six_rows_115
```

[offline.log](offline.log) is the output of the first command.
