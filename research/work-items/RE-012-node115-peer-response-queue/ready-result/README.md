# RE-012 #3927 peer queue greeting receive result

Node-runtime, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base a03a711bc275961b6e6bbf7e7f0db436c7542644. Replayed after rebase onto 14f9f415beee642f1894d2fbeabde78c074d763a.
Static analysis plus offline Rust projections only.

## Reproduce

Run from the repository root with versions in offline.log.

~~~sh
set -eo pipefail
p=research/work-items/RE-012-node115-peer-response-queue
q=$p/ready-result
python3 -B "$q/check.py" | diff - "$q/offline.log"
bash "$p/draw/test.sh" | diff - "$q/test.log"
cargo clippy --manifest-path src/node115-peer-queue/Cargo.toml --offline --locked --all-targets -- -D warnings
bash "$q/history.sh" | diff - "$q/replay.diff"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

Change types: non-ui
Test results: 33 crate tests and 96 caller traces per profile. Strict Clippy passed. Five prior probes retained their outputs except source hashes, detailed in replay.diff.
Proof of change: The prior Receive retained only a limit and socket, losing distinctions between nonzero input bytes. Now the decoder gets the original mode, matching the zero extension at 0x2b6888c. Read failure bypasses both callbacks and conversion precedes release of an owned frame.
Runtime logs: offline.log has SHA, FDEs, selected bytes, instruction controls and trace comparisons. test.log records the crate tests.

Original ELF VAs, .text file offset VA minus 4096. The low byte saved at
0x2b67eed becomes both the selector for 1000 versus 4000000000 and
the byte stored independently at +0x470. The RIP-relative 25-byte
context is in the first load segment at file offset equal to VA.
The poll at 0x2b687a7 uses stack +0x110 for its output. Its single
return follows the state store at 0x2b79b68. Three direct jumps to
that store bring tags 3, 4 and 5 with the pending sentinel (bit 63
plus one). Normal fallthrough writes 1 after returning three words.
Thus the two cleanup helpers in sibling ready-drop are structural
caller edges, skipped for the observed ready path. A resumed body
transfers its allocation at 0x2b79b32 when the marker is zero.

The high bit alone routes the second word to common error handling
at 0x2b6897e. Otherwise 0x2b688b4 supplies a borrowed pointer and
length, limit, mode, context pointer and stack length to 0x26fe940.
Bit 63 plus five selects the 32-byte conversion at 0x2b688f2.
Both decoded paths test capacity before the deallocation call at
0x2b68931. Success preserves two words and a 144-byte tail through
0x2b68c4c. Both outcomes set the wrapper state to 1.

## Implementation and comparison

Independent Rust in src/node115-peer-queue/connect/registration/deadline.rs
and deadline/receive.rs. The private mode field requires construction
through the existing sender. Receive::finish consumes a ready result.
Result types project the observed branches without reading inactive
storage. The original socket is retained for the next step. The probe
uses the real queue attempt, ready socket adapter and greeting sender,
optionally suspends and resumes the body, then supplies the scripted
poll result. The decoder sees the same pointer. A drop witness F marks
nonzero capacity, including an empty slice with reserved storage.
Fixtures with modes 2 and 255 test byte preservation only, without
claiming those values occur on the network.

## Results and limitations

Both builds matched 25488 trace bytes against static expectations
including 0, 3 and 1000 initialized bytes. All 57 instruction
perturbations rejected. No new compiled comparison or registration.
The witnesses represent callback order, not allocator instrumentation.
No decoder internals, conversion formatting, unwind, subsequent logging,
socket disposition or full gate claimed. Next trace the stage 4
untimed header poll and establish which queue inputs reach it.
