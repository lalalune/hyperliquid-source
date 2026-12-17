# RE-009 #3923 · ABCI digest support from flat candidate rows

Linux AMD64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d31950852d7f73c5c27495bf42a3a5646caaed54. Source and probe are in
the commit containing this packet. All addresses are ELF virtual addresses.

## Question and prior boundary

Which physical rows reach each key collector when a candidate wraps?
RE-017-node115-digest-selection-transition and RE-017-node115-digest-support-gate
established the call order and prefixes. The base crate's only Rust unit
lib.rs took ready sets in supports and count_gate and supplied raw_count_gate
for the strict binary64 comparison. Its sole path dependency
node115-staking-weight-comparison supplies the checked selected and total
folds with a strict 3x versus 2x comparison. Its 40-byte row_fields helper
does not describe either candidate row. New flat.rs supplies the two spans
and prefix sets to the same predicates. No dependency change.

## Observations

offline.log retains selected bytes, Capstone Intel disassembly, calls and
results. The verifier reads four .eh_frame records directly at the indexed
addresses using the pinned PC-relative signed 32-bit layout, checks extents,
decodes all 825 instructions and checks local direct branch boundaries.
These checks do not establish exhaustive reachability.

* At 0x28a9dca the first word goes through NEG/JNO, excluding the signed
  minimum from the flat branch. At 0x28a9eb0 the second descriptor at +32
  uses an explicit comparison with that sentinel. Each flat block starts
  with RAX holding the descriptor's first word.
* 0x28a9df9 and 0x28a9eee load word 3. Zero bypasses word 2 and produces
  four equal pointers. Otherwise CMOVAE at 0x28a9e0b and 0x28a9f00 selects
  word 0 for subtraction from word 2 on unsigned greater or equal.
  SUB/JA at 0x28a9e1b and 0x28a9f10 takes the split path only when word 3
  exceeds the remaining space. IMUL by 104 or LEA times three followed
  by shift five scales offsets from word 1. Tag 2 and four endpoints go
  to stack offsets 0, 8, 16, 24, 32.
* 0x28a9e8a calls 0x22bbe80. Its tag-2 path swaps to the second range
  on exhaustion (0x22bbee5 and 0x22bc0b6), advances 104 and loads two
  16-byte halves. The 0x36c7f70 result gates the second construction
  at 0x28a9eae. 0x28a9f8b calls 0x22bb880 with analogous swaps at
  0x22bb8eb and 0x22bbae2, stride 96 and loads of 16 plus four bytes.
  Only then does 0x28a9f99 call 0x2738c80, including on a zero fraction.

## Interpretation and limits

Model words as capacity, base, head and length. Assume initialized backing
slots, valid unique logical keys, successful helpers and unchanged views.
The host rejects length above capacity or a nonempty head still out of range
after one subtraction. None is a host guard, with no claim about invalid
native input. Synthetic high heads exercise arithmetic without implying
producer reachability. The span comparison starts inside each flat branch
and ends after its four stores. It uses base-relative offsets and compares
all endpoints, including empty ones. No byte masks or target execution.
Prefix extraction and composed results have selected instruction evidence
and Rust tests, without a differential oracle for the complete gate.

The base catalogue has zero overlapping windows for 0x28a9db0..0x28aa04e
and 0x2738c80..0x2738e7f and zero seed items. No registerable identity
candidate or gate change. Native ownership, deduplication of malformed
inputs, allocation, unwind, indirect calls, relocations, data and whole-ELF
identity remain open. Next trace the nonflat paths through 0x2390200 and
0x238a120. This does not authenticate a digest or establish checkpoint trust.

## Evidence

- Change types: non-ui
- Test results: From repository root run the commands below. The verifier
  prints exact locked offline Cargo and rustc 1.95.0 commands, tests the
  crate and builds the probe against its real rlib. Six tests pass, up
  from four supplied tests. Full suite deferred to integration.
- Proof of change: The old API had no span producer. For each width the
  probe matches 3,281 descriptors including 1,360 splits against a static
  reduction of decoded operands and branches. Capacities 0 through 16,
  heads below twice capacity, all lengths through capacity, plus empty
  input with maximum head. Two independent in-memory opcode corruptions
  change CMOVAE to CMOVA and fail endpoint comparison at head equal to
  capacity. The same logical row can then occupy a different span.
- Runtime logs: offline.log contains the static comparison and host test
  stdout. An initial verifier attempt failed parsing Capstone's decimal
  displacement 8. The verifier now handles that spelling.

~~~sh
p=research/work-items/RE-009-node115-part-abci-05-proof
make doctor
make verify
python3 "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~
