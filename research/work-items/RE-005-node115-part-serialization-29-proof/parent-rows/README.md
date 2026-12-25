# RE-005 #3907 · Certificate vector before normalization

Serialization fork, Linux x86-64 #115, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b7ea1963d4d23c489f9770ad7a315e2ce60c8ac5. Independent Rust under
src/node115-bincode-container-codec in src/lib.rs and tests/parent_rows.rs.

## Reproduce

From repo root with the Linux tools in offline.txt run

    q=research/work-items/RE-005-node115-part-serialization-29-proof/parent-rows
    bash "$q/run.sh"
    (cd "$q" && sha256sum -c MANIFEST.sha256)

Only offline Rust and static parsing run. Log paths shortened. Replay uses
the sibling parent-prefix ELF reader and compares two object reports.

## Evidence

Change types: non-ui
Proof of change: The base stopped before the row count. decode_parent_rows
now reads either prefix, the vector and each row in input order.
Runtime logs: offline.txt contains tool versions, source hashes, target
ELF VA disassembly with FDE bounds, object bytes and controls. The parent
excerpt passes 0x29357b0 via rdx into 0x232d270 at 0x2e3c45e.
At 0x232d2b1 the decoder multiplies by 96 and checks addition overflow
before storing the charge and comparing the limit. Initial capacity caps
at 10922 rows. The refund at 0x232d3d4 precedes call r14. Two row calls
read 20 bytes then two groups of four varints and a raw byte. Group
reservation at 0x2cd7dbb precedes the per-word refunds. The resulting
limited charge is 85 per success, independent of encoded length.
Field names are inferred. No cryptographic interpretation.

Test results: 24 tests per profile including 180 cut/budget combinations,
24 invalid limb cases, three count failures and two timeout cases.
Ten direct calls and the callback path checked. Address reader 0x2cd7d20
matches 102/102 raw and rejects every single low-bit change. Tail
0x2cd7830 matches 280/291 raw and 284/291 after PLT32 S+A-P placement
to 0x2cd7d90. No masks. Slice length decrement precedes the byte load
in this build. Row and limb bodies differ in size (404/428 and 373/540).
No new registration for previously covered readers. Caller, helper,
allocation, unwind and ELF identity remain open. No gate requested.
Next check the post-vector duplicate handling at 0x2318520.
