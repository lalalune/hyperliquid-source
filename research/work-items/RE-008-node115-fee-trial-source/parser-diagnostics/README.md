# RE-004 #3913 · Trial decimal parser diagnostic selection

Fees, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and evidence base 22ab735b520da926c0c975091183863ec088e6a2.
Uses the locked node115-fee-trial contract and its licensed rust-core.

## Reproduce

From repository root with the offline.log versions and Capstone 5.0.7.
Only locally built Rust tests execute. The target is read as ELF data.

~~~sh
p=research/work-items/RE-008-node115-fee-trial-source
d=$p/parser-diagnostics
sha256sum -c "$p/MANIFEST.sha256"
bash "$d/build.sh"
cmp work/i3913/a.log "$d/comparison.log"
sha256sum -c "$d/MANIFEST.sha256"
~~~

## Evidence

Change types: non-ui

Test results: offline.log records two ThinLTO builds, identical executable
and log hashes, 18 tests passing each. The interrupted comparison required
the historical parser log verbatim. The fresh build first failed that check.
Only the caller's slot moved (751b70 to 751b20). The first two comparison.log
lines retain both instructions. The parent replay resolves the new RELATIVE
addend to the same FromStr symbol at 6b55c0 and checks the node call at
4309a48. All other parent log lines must still match exactly.

Proof of change: ../linked-slow-parser stopped at three slice calls
(16827b0, 16822bd, 16822d8) and six bounds calls (167e6a1, 167e6b6,
167e6cd, 167e88c, 167e8a1, 167e8bc). Now the linked build reproduces
both bodies, their panic_fmt and integer Display bodies, four encoded
message templates and all 100 digit pairs. Slice failure first selects
start beyond length, then end beyond length, then reversed range.
The remaining fallthrough to the end diagnostic is a branch observation
only. These edges do not establish reachability for admitted strings.

Runtime logs: comparison.log retains original ELF VAs, FDE bounds,
nm extents, both byte streams and destination checks. Four complete
bodies have 511/571 raw bytes equal and 511/511 equal outside the final
four bytes of 15 paired RIP operands. No raw-equal body. Each slot resolves
by relocation type 8 and symbol address or points directly to checked
data. All 15 destination shifts, 511 unmasked byte changes and six
branch/operand mutations rejected. No other masks.

The catalogue already covers these shared windows. No registration or
gate requested. Unwind implementation, pad_integral body, exception
delivery and whole trial identity remain open here. Next check the
trial discount and benefit paths on unordered and signed-zero inputs.
