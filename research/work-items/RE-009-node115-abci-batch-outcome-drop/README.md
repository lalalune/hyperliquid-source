# RE-009 #3923 · Which drop handles each indexed batch reply?

ABCI, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c4898211e5. This packet resolves three direct element-drop edges
marked callee_body_equal=false in the [parallel runner](../RE-009-node115-abci-batch-runner-parallel/compiled.json).
All addresses are ELF VAs. No node execution or acceptance change.

## Evidence

The in-place collector at 0x231b820 calls 0x2781f30 at 0x231b8fd
and 0x231b988, advancing by 72 bytes at 0x231b8f6 and 0x231b981.
It calls 0x28235c0 at 0x231b962 and 0x231b9a8. That owning iterator
also calls 0x2781f30 at 0x28235f3. The 72-byte vector cleanup
at 0x2775050 instead calls 0x230f410 at 0x2775073.

[roots.rs](roots.rs) takes the addresses of the destructors on the MIT
[batch fold Outcome](../RE-009-node115-abci-batch-fold/probe/up.rs).
The same two-unit build produces both versions of its drop glue. The
iterator references the plain symbol. The vector references a ThinLTO
copy with the same Rust hash. The object and target agree on both
edges and on both dispatch tables. The layout model has a 64-byte
outcome with an inline Result and an optional 20-byte user. A 15-case
success enum leaves tag 15 available for the error.

| Tag | Offset from 0x2781f30 | Observed release | Model |
|---|---|---|---|
| 0 | +0xd1 | 48-byte stride, inner byte below 4 skips | Vec of details |
| 1 | +0x7e | 24-byte stride, signed capacity above zero | Vec of optional strings |
| 3 | +0x13b | capacity times eight | Vec of words |
| 4, 5 | +0x29 | minimum signed word or zero skips | optional string |
| 12 | +0x44 | 24-byte stride, nonzero capacity | Vec of strings |
| 15 | +0x12c | nonzero capacity | error string |
| 2, 6..11, 13, 14 | +0x15d | return | no owned fields to release |

The unsigned bound above 15 also returns. This does not authorize
constructing invalid Rust discriminants. The second body at 0x230f410
tests 15 separately and dispatches 0..12. The tag assignments and
ownership checks are observed. String contents, domain names and
non-dropping fields cannot be recovered from release alone.

## Implementation and comparison

[verify.py](verify.py) uses the MIT allocator boundary in
[history heights](../RE-009-node115-abci-history-heights/probe.rs).
Only independently compiled objects are inspected. The linked allocator
is outside the build. Each complete STT_FUNC is compared against one
complete .eh_frame FDE. Two builds agree including symbols, relocations
and frame data. [census.json](census.json) retains object offsets into
[bodies.bin](bodies.bin), differences, bindings, FDEs, both frames,
table addends and target bytes. Replay tolerates renumbering rustc and
ThinLTO hash suffixes only.

| Start | Length | Raw equal | Equal outside RELA | Table |
|---|---:|---:|---:|---|
| 0x2781f30 | 359 | 339 | 339/339 | 16 at 0x5f5fa8 |
| 0x230f410 | 381 | 362 | 361/361 | 13 at 0x5ea650 |
| 0x28235c0 | 104 | 96 | 96/96 | none |
| 0x2775050 | 99 | 91 | 91/91 | none |

Only four-byte object PC32, PLT32 and GOTPCREL fields with addend
-4 are masked. Placing all 14 fields reproduces 943/943 bytes.
All deallocator references bind slot 0x64df4a0 with RELATIVE destination
0x635de30. Each table PC32 addend minus the entry offset identifies
an instruction boundary. Re-encoding these destinations relative to
the table base reproduces every target word. CIE and CFA agree, with
no personality, LSDA or vtable required for these bodies.

Two of 73 same-size FDEs qualify for the first body. The peer 0x2c9f490
also agrees after binding its separate table at 0x60b904. Its callers
remain unassigned here. Only 0x2781f30..0x2782097 is registered,
as a rust-core dependency. No second credit for the peer or the three
previously registered helpers. The extra Vec<Outcome> root provides
build context only. Its 95-byte candidate had no same-size qualified
FDE in exploratory comparison.

## Reproduce

From repository root, Linux x86-64, Python 3.12.3, Capstone 5.0.7,
rustc 1.95.0 with LLVM 22.1.2. The [offline log](offline.log) records
all compiler options. No Cargo dependencies or network are required.

~~~sh
D=research/work-items/RE-009-node115-abci-batch-outcome-drop
bash "$D/run.sh" > work/replay78.log
cmp "$D/offline.log" work/replay78.log
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B -m pytest -q tests/test_abci_batch_*115.py tests/test_byte_window_overlaps.py tests/test_register_census_delta.py tests/test_byte_windows_io.py
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
~~~

Registration on the base used `bash "$D/register.sh"` then `make catalogue`.
Opcode and extent mutations fail. Flipping a displacement survives
masking and changes its decoded destination. Swapping tags 0 and 1
changes both text and table. Moving tag 12 to 13 passes text and fails
table equality. Narrowing the words to u32 preserves the table and
fails text. The allocator implementation, other vector instantiations,
full linked layout and ABCI denominator remain open. Next compare
the 0x2705280 action fold producing the indexed outcomes.
