# RE-012 #3921: complete quoted amount wrapper comparison

Component: info-api, position/account response encoding. Linux x86-64 node
#115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base/reference: `c631c4a869529abfea2c8e8e3e4a02f509b33455` (coordinator w13).
Independent MIT Rust; no inferred source copied. Only this new packet changes.

## Result and distinct scope

The complete native FDE `0x2edf980..0x2edfa63` now has a compiler-produced
Rust wrapper comparison: **227/227 bytes equal after seven ELF relocations**,
no byte masks. The previous position-json/TWAP packets observed this body but
did not compile it; a scan of every byte-window shard found no registered
window beginning here. This is separate from the prior 322-byte formatter at
`0x44a61d0` and does not repeat or resolve that formatter's remaining mismatch.
No registry, generated file, existing source, gate or component percentage changes.

`candidate.rs` recovers the wrapper's ownership and write order. It obtains an
owned String from an external Rust-ABI formatter, borrows its contents, writes
an opening quote, escapes contents, writes a closing quote, and drops the String.
The output is passed through a mutable reference to a Vec reference. The native
zero success word is modeled as usize; its original Rust Result type is unknown.

## Original observations and attribution

Coordinates are unrebased ELF VAs. `target.json` contains focused body/FDE/CIE
bytes, their file offsets and hashes, the full target digest, two complete
consumer bodies, dynamic GOT records, PLT evidence and the exact seed record.
The catalogue has no inferred-address seeds. FDE fields are decoded and all
three CFGs are completely decoded, with internal branch-boundary checks.
`observations.txt` preserves the measured body and compact caller transfers.

The amount map-entry writer `0x2ebfd30..0x2ebfeb0` tail-jumps here; optional
amount writer `0x2ec4170..0x2ec434e` calls here on presence. Existing
RE-012-position-integer-115/position-json establishes these consumers as
size/value/PnL/ROE/margin and optional-price fields; account-response fields
share the map-entry writer. This supports an info-api allocation, not exclusive
ownership: other components also serialize amounts through this wrapper.

The native formatter call at +0x15 uses GOT `0x64e5bd8`, whose RELATIVE addend
is `0x44a61d0`. The String words at stack +8/+16/+24 are capacity/pointer/length.
Both quote writes check Vec capacity against length, reserve when equal,
then reload length. The escape call is `0x2ecabd0`; both reserve calls are
`0x2ef3770`. Nonzero String capacity triggers deallocation through
`0x64df4a0` (RELATIVE `0x635de30`) both normally and at the cleanup landing pad
`0x2edfa43`. Cleanup resumes through `0x63f0a50`, whose PLT/GOT relocation names
`_Unwind_Resume`. The formatter call precedes the wrapper's cleanup region.
No captured code is executed, translated to executable memory, or transplanted.

## Reproduce

From repository root, with Python 3, pyelftools, Capstone and rustc 1.95.0:

```sh
python3 research/work-items/RE-012-i3921-info-api-rebuild-amount-wrapper/replay.py
```

No arguments, network or Cargo dependencies. rustc uses edition 2021, opt-level
3, overflow checks and 16 codegen units, emitting relocatable ELF objects.
Builds are sequential (one compiler process); no machine-specific toolchain path.
The replay extracts the whole symbol and all seven actual ELF relocations,
checks offset/type/addend/symbol, places PC-relative operands, and compares the
complete body. Binding destinations were learned from original static evidence;
this is not a blind linker-layout prediction. It also checks live target and
focused helper hashes. `helper-records.json` snapshots only the two precise
prior raw-equal helper records and compiler excerpts; these 694 bytes are prior
work and are not new coverage. The new escape implementation is not that prior
compiler body, and its machine identity is not claimed.

At repository root the entire target digest is authenticated before reading
slices. An isolated packet replay checks sealed excerpts and explicitly reports
that the complete target is absent. Two different absolute isolated packet
paths reproduce the same compiler body, relocations and results. Neither replay
requires historical Git objects, shared generated registries or prior source.

## Checks and retained negatives

`comparison.json` and `validation.txt` record actual results and commands.
The wrapper tests use a controlled formatter and system allocator, executing
only independently authored Rust. They cover 2,160 combinations of empty/finite/
nonfinite text, UTF-8, quotes, backslash, control escapes, 80 buffer capacities
and empty/half-full/full prefixes. Negative-zero input bits are checked at the
formatter boundary. Two additional cases verify formatter failure leaves the
output untouched and escape failure leaves the opening quote without a closing
quote. These are helper-contract tests, not numerical formatter parity tests.

All 227 single-byte candidate mutations, 21 relocation geometry/type/referent
mutations, four FDE boundary shifts and two compiled source mutations fail:
**254 controls**. Source controls change the quote byte or success word and
must fail the actual Rust assertions (exit 101). No controls are disabled.
`negative-trials.json` retains original compiler output for three unsuccessful
shapes: external escape/one CGU (187 bytes), extend-slice/public escape
(222 bytes), and retaining length across reserve (227 unequal bytes).
An incompatible `--emit=obj -o`/16-CGU trial warned and reset to one CGU;
final builds use `--out-dir`. An initial observation export failed formatting
an absent caller LSDA as hexadecimal; it was corrected and rerun before checks.

## Limitations and next question

This establishes one complete wrapper's code correspondence under named helper
bindings. It does not link an integrated serializer: formatter implementation,
escape-body equality, allocator implementation, reserve implementation in this
new build, Rust ABI stability across toolchains, CFI/LSDA program identity,
OOM behavior and whole-ELF identity remain open. The allocator adapter exists
for code generation; only tests with the system allocator execute. Complete
unwind behavior is not established by the matching landing-pad instructions.
No full-suite, hosted-CI, captured-runtime or full identity claim is made.
Next replace the formatter boundary with a fully matching Rust body and compare
the integrated helper graph without remapping an unequal local escape body.
