# RE-012 #3927 · Who releases the restart join waker on detach?

Node-runtime, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and target checkout e878a1d6252b0300dfe136da3fba718a5b8425ef.

## Reproduce

From repository root with Python assertions enabled run
`bash research/work-items/RE-015-node115-restart-threshold-source/restart-detach/replay.sh`.
[Offline log](offline.log) includes input hashes, versions, ELF image VAs,
FDEs, relocations, disassembly, LSDA call sites, test and trace results.
Only reconstructed Rust executes. No captured binaries or network.

## Evidence

Previously [child drop](../restart-join-drop/README.md) left dispatch
through slot 4 opaque. At 0x2b3ca6f spawn sets header 204 and table
0x6449b00 at +16. See [task construction](../restart-output/README.md).
At 0x2ac01b3 a failed 204 to 132 CAS selects [task+16]+32. RELATIVE
0x6449b20 resolves to 0x2b19230..0x2b194e3 (exclusive end).

The CAS at 0x2b1926c requires interest bit 8. Complete bit 2 selects
mask -9, otherwise -27. Only complete tasks dispose of stage +56 and
install tag 2. The saved post-CAS value in r13 controls whether to skip
waker disposal at +112. A completing worker can thus retain ownership
of a registered waker through notification. At 0x2b1936c the old count
shifted by six distinguishes underflow, last and retained. Last calls
0x2aaf700 and releases size 256 with argument 7.

LSDA 0x2624b0 puts the stage call in action 5 with landing 0x2b19413,
installing the replacement, restoring context and reaching payload
cleanup before the slot decision. Waker disposal lands at 0x2b193e5,
clears the slot and resumes unwind without the decrement. The first
replay expected action 7 for stage drop. Decoding located that action
at 0x2b1932a instead. The corrected replay verifies both cleanup paths.

## Implementation and results

src/node115-restart-delay/src/detach.rs models this transition alongside
[worker completion](../restart-completion/README.md). 22 tests passed per
profile including both orders of completion and withdrawal and a header
change during panicking output disposal. Dev and release agree on 1,920
traces against a static model using decoded operands. Each row records
header, mode (paired normal/panicking output for absent, ordinary and
panicking waker), outcome (retained/last/panic), final header, slot
presence, consumed flag and headers at output and waker drop (MAX if
absent). Includes malformed flags, empty reference counts and impossible
initial slots. Omitting the fast path changes four synthetic rows only.
Always clearing registration changes 480, escaping output panic 240,
catching waker panic 238. Zero unmodified mismatches.

Exclusive payload access, SeqCst, ordinary Rust panic payloads and
synchronous callbacks are modeling choices. No TLS implementation,
scheduler races, double panic, compiled-byte match, masks or gate claim.
Next trace last-reference destruction at 0x2aaf700.
