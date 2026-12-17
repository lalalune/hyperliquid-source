# RE-004 #3913 · Fee trial rate conversion at 0x36a5540

Fees, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline e32cc41f15. Static only. The [start trial rebuild](../RE-004-node115-start-fee-trial/README.md)
left the four-string conversion behind a call boundary. This packet compares that
body and the separate single-string conversion used by the last field.

## Evidence

Change types: non-ui

Proof of change: [Full target bytes, build hashes, RELA and unwind rows](census.json)
and [unlinked Rust bodies](bodies.bin) in table order. All ranges are half-open ELF VAs.

| Range | FDE VA | Raw equal | Equal outside RELA | Decoded rows equal |
| --- | --- | ---: | ---: | ---: |
| 0x36a5540..0x36a58c8 | 0xe01370 | 867/904 | 864/864 | 8/8 |
| 0x421e4e0..0x421e630 | 0xe8b568 | 325/336 | 324/324 | 11/11 |

Runtime logs: [Offline object and ELF checks](offline.log), [Rust fixture tests](test.log).
Test results: Two reproducible relocation-qualified comparisons, zero raw-equal
bodies. One new fees window. The second body is shared with
[factor conversion](../RE-017-node115-decimal96-source/README.md) and receives no fees credit.

### Observations

The 1,774-byte caller at 0x3c18390 calls the converter at 0x3c184d6 and
compares the returned tag with 0x1a2. Input String records are 24 bytes apart.
The checks at 0x36a5551, 0x36a55ca, 0x36a5640 and 0x36a56b3 compare byte lengths
against 101 in record order 1, 0, 3, 2. Excess length returns tag 0x158 with
a pointer to that record. The first three paths inline the parse, decimal
conversion and error-drop sequence. The final call at 0x36a56bf goes through
0x64e6af0 to 0x421e4e0. On success the four doubles occupy output offsets
8, 16, 24, 32 in evaluation order, and 0x36a570a writes 0x1a2.

Each parse through 0x64e4e60 reaches 0x43099f0. Tag 0x1a2 selects the
16-byte decimal for conversion through 0x64e4e68 to 0x5c44b40. A missing
float gives tag 0xaf. On success the unused error is dropped via 0x42320d0.
The census checks all three R_X86_64_RELATIVE entries. Only four-byte
GOTPCREL (9) and PLT32 (4) operands with addend -4 are excluded in the
unplaced comparison. Evaluating each displacement from the specified slot
or direct callee, addend and field VA reproduces both entire bodies.
All jumps stay in the respective FDE, no LSDA or vtable reference was seen,
and the masked .text search returned one hit for each body.

### Inference and limits

[app.rs](app.rs) names the lanes following the fee-trial model. These bodies
establish the permutation, independent of economic names. [ext.rs](ext.rs)
uses an error layout model adapted from the MIT
[global number parser packet](../RE-010-i3912-vote-global-number-parsers/).
The other enum variants model size, niche and drop behavior. Their original
meanings are unknown. The local parser, float and drop bodies are fixture
boundaries of 1113, 81 and 194 bytes versus target 502, 669 and 842. Their
implementations, accepted grammar, rounding and transitive dependencies are
outside this comparison. No whole-program layout or component identity claim.
Next compare the parser at 0x43099f0 with its decimal and fallback branches.

## Reproduce

From repository root on x86-64 Linux with Python 3.12, Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0. Use fresh work/trial-{a,b,neg}
directories. [build.sh](build.sh) uses rustc directly, std only, opt-level 3,
overflow checks, four CGUs and ThinLTO. Only the local fixture tests execute.

```sh
p=research/work-items/RE-004-fees-trial-rates
make fde-index
bash "$p/build.sh"
python3 "$p/census.py" > work/trial-replay.log
diff -u "$p/offline.log" work/trial-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m pytest -q tests/test_start_fee_trial_115.py tests/test_re010_fee_trial_115.py tests/test_fees_closure_115.py
```

The two positive builds agree on code, fields and unwind rows. Removing
the separate single-error drop use in the helper crate gives 853 and 201
bytes, excluded in full. All 9,920 single-bit mutations and 13 displaced
bindings fail equality. The three Rust tests check the 100/101 UTF-8 byte
boundary, first failure, conversion failure, success order and layout.
Use `census.py --write` only to regenerate the compact extracts.
