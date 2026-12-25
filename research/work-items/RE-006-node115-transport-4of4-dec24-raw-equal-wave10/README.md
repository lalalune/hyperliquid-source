# RE-006 #3911 · Relocation placement of the last 3 transport windows, wave 10

- Component: `transport`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run. Nothing built is run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux.
- Claim: the filled bodies are equal; three of their 72 fields are read from #115. No registry entry and no gate changes.

## Question

The [identity ledger](../RE-006-node115-transport-4of4-dec24-identity-ledger/README.md) had three transport functions whose code
was not equal in every byte. Two compiled sources for them exist. Which address does each remaining field get?

## Result

| Window | Bytes | Function | Compiled source | Fields |
| --- | ---: | --- | --- | --- |
| 0x1505980 | 198 | error message of the JSON branch of `savep` | [wave 9](../RE-006-node115-transport-4of4-dec24-raw-equal-wave9/README.md) | 12 placed |
| 0x17409d0 | 198 | same | same | 12 placed |
| 0x4784130 | 1,559 | IP rate-bucket constructor | [rate-buckets-call-once](../RE-006-node115-transport-4of4-dec24-rate-buckets-call-once/README.md) | 45 placed, **3 read** |

[placed.bin](placed.bin) has the three bodies in this order; [records.json](records.json) has every field with its rule.

## Finding: neighbours show which copy of a library function a codegen unit uses

rustc compiles a generic library function into several codegen units, so #115 has 44 copies of `<&str as Display>::fmt`. Wave 9 took
the copy nearest to the window, which is wrong for both closures. The copy that the *nearest other user* calls is right:

| Callee, field | Copies | Rule right, of the other functions that use one copy |
| --- | ---: | ---: |
| `<&T as Display>::fmt`, +19 | 44 | 3,359 of 3,403 |
| `anyhow::__private::format_err`, +61 | 14 | 95 of 97 |
| drop of `io::Error`, +114 | 34 | 1,381 of 1,458 |
| drop of `serde_json::Error`, +180 | 10 | 37 of 41 |

[rule.json](rule.json) has the counts; `verify.py` makes them again on each run. The three windows are `0xCC` in the image that it searches.

## The constructor

43 fields are those of [rate-window-placement](../RE-006-i3911-transport-dec24-rate-window-placement/README.md), by its rules, some of
which are heuristics or inputs. The other five:

| Field | Destination | Basis |
| --- | --- | --- |
| +528 | Location `function.rs` 250:5 at 0x6497640 | #115 has three; one lies among the constants already placed for this window |
| +195 | `RandomState` keys, thread-local offset -1104 | bound by name in [tcp-stream-polls](../RE-012-node115-tcp-stream-polls/) |
| +37, +400 | `<String as Display>::fmt`, copy 0x4782240 | **read** |
| +846 | `FnOnce::call_once`, a three-byte function, copy 0x4783530 | **read** |

For the read fields only the code of the destination is checked. The neighbour rule does not carry over to them: for `String` it is right for 182
of 226 functions and gives the wrong copy here, and for the three-byte function it is right for none of 28.

## Limits

- The rule was found by looking at these windows: I knew the right copies when I chose it. The counts on the other functions are
  the independent part. It is not certain; it fails for 2 to 10 percent of them.
- The eight other fields of each closure are image-wide destinations taken from wave 9, where 0x4773ef0 has the same ones. That includes the
  message `savep `, by which wave 9 selected the closure.
- Which of the three Locations is meant depends on a heuristic of rate-window-placement, the grouping of constants.
- Equal code does not prove source names; the harness types are stand-ins.

## For the shard owners

The registered bodies of 0x1505980 and 0x17409d0 (`exact-copies.json`) come from another closure, and that of 0x4784130
(`re-012-i3911-rate-buckets-new-4784130.json`) lacks the field at +528. `placed.bin` can replace them, at offsets 0, 198 and 396.
[wave 9](../RE-006-node115-transport-4of4-dec24-raw-equal-wave9/README.md) has 0x4773ef0 and
[wave 7](../RE-006-node115-transport-4of4-dec24-raw-equal-wave7/README.md) has 0x50df4c0 in the same way.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-raw-equal-wave10
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # both sources twice, under a minute
    python3 -m unittest tests/test_transport_4of4_dec24_raw_equal_wave10_115.py

[offline.log](offline.log) is the output of the second command.
