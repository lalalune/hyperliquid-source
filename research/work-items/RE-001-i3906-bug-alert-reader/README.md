# RE-001 #3906 · The BugAlertAck JSON reader at 0x1596860

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF VAs. The node was read statically throughout.
The [earlier study](../RE-008-alt-state-type-decoders/README.md)
left a 2,666-byte candidate for a 2,643-byte reader. The
[Foundation inventory](../RE-001-node115-foundation-binary-inventory/inventory.tsv)
assigns it to the base crate along with its two writers.

## Compiler experiment

Source base `e992f99cc2eb9860aee38629ffe98e6a337a196e`.
[build.sh](build.sh) builds a temporary copy of the project's MIT
`RE-008-alt-state-type-decoders/harness/misc` probe with its existing
allocator, time representation and derived records. It selects the
vendored serde_json 1.0.152 with [Cargo.lock](Cargo.lock), four codegen
units, release ThinLTO and overflow checks. The [patch](reader.patch)
reaches the JSON reader through a trait implemented for serde_json::Value
and also retains the JSON readers of Vec<BugAlertAck> and Texts.

| Same trait and codegen settings | Compiled bytes | Difference from target extent |
| --- | ---: | ---: |
| Keep Ignore and the tuple only as neighbors | 2,666 | +23 |
| Remove all four neighboring JSON readers | 5,231 | +2,588 |
| Keep all four | 2,643 | 0 |

[The two misses](controls.log) show that keeping these extra callers
changes the generated code. No inference of the original crate graph,
production flags or actual caller set follows.

## Comparison

Two clean builds reproduced the [unplaced body](raw.bin), the
[relocation and frame records](records.json) and the [placed body](placed.bin).
The StrRead deserialize_struct specialization for BugAlertAck spans
`[0x1596860,0x15972b3)`, exactly the #115 FDE. Before placement 2,385
positions agree, including 2,371/2,371 outside ELF relocation fields.
After placement 2,643/2,643 agree. One complete body, zero masks.

The [replay](replay.py) requires exact zero placeholder operands in the
compiled code. It checks the decoded instruction and computes each signed
displacement from the observed destination, the RELA addend and the field
VA. The destinations were read from #115. This is target-assisted
placement. There are 32 PLT32, 13 GOTPCREL and 23 PC32 fields, each
four bytes wide. No other bytes change. CIE, CFA, personality, LSDA
and all 29 call-site entries agree under the existing
[unwind comparison](../../../tools/unwind_compare_115.py), which compares
the CIE with the personality pointer blanked and its identity separately.

The object binds the 13-byte code_location and 16-byte last_seen_before
names to `0x4680ab` and `0x456640`. The missing-field and duplicate-field
templates are at `0x4325c4` and `0x43351a`. The Expected descriptor at
`0x63fee90` points to the 34-byte name at `0x4680b8`. The visitor vtable
slot at `0x63ff5a8` resolves to `0x1500a00`.

The Location records at `0x63ff260`, `0x63ff560` and `0x63ff578` agree
on lines and columns. Remapped probe path lengths are 74, 72 and 72
versus 60, 58 and 58 on #115. These data objects remain different.
The code placement does not establish callee identity, correctness of
the harness's simplified date parser, runtime behavior, or the component
identity gate. Next compare the DateTime conversion behind the reader.

## Reproduction and checks

Linux x86-64, Python 3.14.10, Capstone 5.0.7, rustc 1.95.0.
Run from the repository root. Cargo runs offline and locked. The target
linker is `true` to retain post-ThinLTO objects without running a probe.
Use the printed build directory as BUILD below. Run the controls last
because they rebuild in that disposable directory.

```sh
p=research/work-items/RE-001-i3906-bug-alert-reader
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh"
python3 -B "$p/replay.py" --objects BUILD/target/x86_64-unknown-linux-gnu/release/deps
python3 -B "$p/replay.py"
python3 -B tools/run_tests.py --only tests/test_foundation_bug_alert_reader_115.py
python3 -B "$p/controls.py" BUILD
```

[Offline results](offline.log) include both positive runs and tests
that change call, GOT and data targets, relocation geometry, a landing
pad, and the first, last and operand bytes of the unplaced body.
