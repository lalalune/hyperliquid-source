# RE-002 #11390 · JSON rejection drop at 0x2f08cc0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `e558ef9e57044b574eaedf34351c5647cdc0fb97`.
Foundation, rust-core. The only new comparison is the complete
[0x2f08cc0, 0x2f08dbc) FDE.

The [rejection response study](../RE-001-i3912-p05-info-json-rejection/)
recovered its caller and reported a 241-byte drop. The [sysroot
study](../RE-002-i11390-sysroot-dec25-w1/) lists 210 and 241 bytes.
The [model](app.rs) keeps the 24-byte layout, two boxed outer errors,
an empty case and a nested pair of boxed errors. Rust derives all drop
glue. It imports the pinned MIT allocator shim from the sysroot study.
There is no custom Drop implementation.

## Caller evidence

At 0x2f07400, the first word selects the table at 0x643510. The four
relative entries select offsets 68, 97, 74 and 80, respectively. These
paths set status 422, 400, 415 or a choice between 413 and 400. The
last path distinguishes the low bit of the original word. The model's
data, syntax, missing content type and buffer labels follow the earlier
caller study. The status paths and size support this interpretation
without uniquely identifying the source type.

The same saved pointer is passed at 0x2f074ca and 0x2f07532. The second
call is on the caller's cleanup path with a nested unwind entry covering
[+303,+311). Inside the child, four dynamic destructor calls have
distinct exception pads. They converge on size and alignment checks
before deallocation and resume. The unwinder resolves through the
0x63f0a50 PLT entry and the dynamic relocation at 0x64ee178.

## Controlled builds

Both flags below are experimental. Local disables SimplifyCFG common
instruction hoisting. Cold sets the LLVM cold callsite threshold to 100.

| Local | Cold | Complete symbol | Observation |
|---|---|---:|---|
| off | off | 210 | shorter than target |
| on | off | 221 | normal path agrees outside the allocator field, cleanup uses a helper |
| off | on | 241 | different layout of the boxed error paths |
| on | on | 252 | all 240 bytes outside the three relocation fields agree |

Two clean builds of the last case agree on the symbol, raw bytes,
relocations and unwind records. Both allocator operands use the same
GOT slot 0x64df4a0. The third field calls the resume PLT entry.
Each uses the observed address plus its -4 addend minus the field VA.
The resulting file has 252 raw-equal, zero normalized-only and zero
unmatched bytes. There are no masks. CIE and LSDA agree, including
all five call-site entries. The object's CFA program has exactly four
additional trailing DW_CFA_nop bytes, checked explicitly.

[Records](records.json) include the unplaced object body and control
digests. [Offline output](offline.log) lists the bound operands.
The build flags, vtable implementations, original source and final
link layout remain unproven. No caller or helper credit, no gate change.

## Reproduce

From the repository root on macOS arm64 with Python 3.14.5 and rustc
1.95.0 targeting x86_64-unknown-linux-gnu, run

```sh
p=research/work-items/RE-002-i11390-json-rejection-drop
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/replay.py" | diff -u "$p/offline.log" -
python3 -B -m unittest discover -s tests -p test_json_rejection_drop_115.py
```

The verifier builds objects only. Neither the model nor the node runs.
The tests corrupt each byte, relocation metadata and unwind records.
