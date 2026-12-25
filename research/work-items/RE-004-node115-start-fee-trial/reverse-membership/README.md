# RE-004 #3913 · Reverse membership before starting a trial

Fees, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `85ffc63546db4105a435bb020420b5f3def33f36`. Static ELF VAs.

## Evidence

Change types: non-ui

Proof of change: child-writer covered the forward vector lookup. This
build also emits the reverse lookup and checks that the Rust membership
probe calls exactly the same hash section as the forward lookup.
The probe's second relocation names the compared IndexMapCore section.
Both target callers use this pair before reaching the forward lookup.

Runtime logs: offline.log has both caller sequences, source and target
bodies, FDE instructions, diagnostic records, source digests for the
other four functions and a wrong-stride Rust body.

Test results: 0x3ed25b0..0x3ed26d2 has 258/290 raw equal bytes,
258/258 outside eight four-byte PC-relative fields, 290/290 after
placement with no mask. CIE and CFI match with zero padding delta,
no LSDA. The four resolved file records match the forward table
search, including path bytes, lines and columns. All four panic slots
resolve as in child-lookup. Two independent builds agree. Each low-bit
flip in placed code failed equality. Two Rust tests passed, including
empty, singleton, value-only miss, all 20 key positions and removal.

## Observations and inference

At 0x5133578 and 0x5133708 the wrappers call 0x4717440. They pass the
result to 0x3ed25b0 at 0x5133588 and 0x5133718. A returned discriminant
of one selects 0xea at output +16. Misses jump to 0x51335d4 and
0x5133764, reaching child lookup at 0x51335f7 and 0x5133787.
At 0x3ed2631 the target triples the index then shifts left four.
The key starts at +8. Replacing the modeled 20-byte value with 28
bytes keeps the 290-byte extent but gives imul by 56 (48 6b df 38)
instead of 48 8d 1c 7f 48 c1 e3 04. The actual value type remains
unknown. Retaining an alternate map user and insert supports outlining.
Neither implies an original source type or a separate target call.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0 (59807616e).
MIT reverse.rs extends child-writer and child-lookup in temporary
directories using their offline locked vendor build, opt-level 3,
one CGU, overflow checks and vendor prefix remapping. Only rebuilt
Rust tests execute. The test harness omits the extra writer user.

~~~sh
p=research/work-items/RE-004-node115-start-fee-trial/reverse-membership
mkdir -p work
python3 -B "$p/check.py" >work/i39rev.log
cmp work/i39rev.log "$p/offline.log"
rustfmt +1.95.0 --check "$p/reverse.rs"
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

Existing dependency window, no registration or gate requested.
The small Rust predicate itself is a probe. Caller text was compared
separately in wide-caller. Panic implementations remain outside scope.
Next replace the two membership stand-ins in the full caller build.
