# RE-005 #3907 | ClientBlockWireOrTx invalid U32 variant

Serialization, part-serialization-11. Linux x86-64 node #115 only.
Reference checkout 18f4691b7180dcc962889c0f3e962ed9080127b3.
Target artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Evidence

Change types: non-ui

Proof of change: The RE-017 replay-payload-pair and RE-005 bincode-fork-codec
replay-envelope packets already identify the family and tag routing. The
client-block-success API retains the rejected number. The new independent
MIT test projection in src/node115-client-block-success/tests/replay_variant.rs
also reconstructs the diagnostic stores. No existing byte-coverage window
overlapped the dispatch FDE on inspection. Candidate for coordinator review
is ELF VA [0x4eff748,0x4eff76c) only.

Test results: 22 passed in each locked offline profile. From repo root run

    make doctor
    make verify
    p=research/work-items/RE-005-node115-part-serialization-11-proof
    python3 "$p/verify.py"
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Runtime logs: offline.log records exact compiler and Cargo commands, versions,
source and object hashes, raw comparison and test output. The verifier uses
work/part-serialization-11. No captured executable runs. The probe builds
twice via rustc 1.95.0 (LLVM 22.1.2) without linking. Cargo separately runs
the crate and integration tests with two jobs. The tag test uses the real
node115-u32-varint reader and decode_replay_frame in src/lib.rs. U64 reader
state handles the valid empty Tx length. Signed scalar and daycount date are
Block dependencies. The replica_clock.rs civil text parser is separate.

## Observations and interpretation

The verifier reads the two PC-relative .eh_frame records and their CIE
encoding, decodes both full spans and checks selected control flow. All three
direct calls in the wrapper at 0x4e49490 enter 0x4eff5f0. This is a focused
xref check. After 0x5821150 returns status 18, EAX carries the decoded U32.
Zero selects the Block path to 0x4fb7760 and one falls through to the blob
reader 0x5824b60. The remaining values reach 0x4eff748 before either child.
RBX holds the output. Offsets 0, 4, 8, 16 and 24 receive byte 5, the full
U32, a pointer to ClientBlockWireOrTx, length 19 and a descriptor pointer.
Interpreting the descriptor as kind 0 and inclusive bounds 0 and 1 is
consistent with the branches. Original source types and padding are unknown.

The seven instructions at .text.replay_dispatch+0x69..0x8d match 28/36
bytes raw and 36/36 with relocation accounting. The only normalized fields
are [9,13) and [28,32) relative to the start. Both R_X86_64_PC32 expressions
use S - 4 - P. Each displacement must resolve to its specific address
(0x919611 and 0x451270 respectively), and all 19 and 16 referenced bytes
must agree with compiler data. No other masks. A standalone constructor
experiment used RDI/ESI and failed raw identity. The dispatch context keeps
the destination in RBX across the reader callback. The following jump differs
(short EB versus near E9), so even the entire basic block is outside the claim.

Tests check 249 direct, four U16 and six U32 encodings, preserving suffix
and charge. Flipping the top bit of widened Tx tag 1 produces 0x80000001.
A limit of 3 fails before consumption, leaving charge 4. Retrying at 8
reaches the variant error. Independent in-memory corruptions of the status
immediate, both PC32 fields individually and the range endpoint must fail.

The callback signatures model only diagnostic dispatch. Valid children,
reader ABI, allocation, unwind, whole-function and whole-ELF equivalence
remain open. No production API, registry or gate changes. Next compare the
separate tag-reader failure copy at 0x4eff69f.
