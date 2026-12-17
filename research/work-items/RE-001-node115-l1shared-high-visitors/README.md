# RE-001 #3914 · upper visitor diagnostic literals

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Review base `a8a597a5cd2e3aaf821bf7a9f781c8ba301a7277`.
This replaces placed comparisons for 15 existing l1-shared FDEs at or above
`0x44db400`. There are **zero new windows**. No acceptance gate changes.

## Observations

The [earlier placement](../RE-001-i3914-l1-shared-relocations/README.md)
resolved every visitor's text reference from the node's literal pool. The
registry counted 375/375 raw bytes. The earlier unlinked candidates could
share a source offset on length alone. For example `0x44dcc90` and
`0x4d9c470` both used offset 995 but print `struct UserAndNonce` and
`struct AgentTracker` respectively. The 25-byte instruction sequences
outside the displacement cannot distinguish those two 19-byte strings.

Each function loads the writer and vtable through RSI, loads slot +24,
addresses its literal by RIP-relative LEA, sets EDX to the length and
tail-jumps through RAX. The Formatter and visitor names are inferences
from that pattern and the text. No runtime vtable identity is claimed.
Two texts have two sites each. Both nonce sites address `0x7d0f05`,
and both UserAndNonce sites address `0x7d0a99`. The remaining eleven
sites have different texts. All coordinates in records.json are ELF VAs.

## Evidence

Change types: non-ui

Test results: Run from the repository root with Python 3.12.3, GNU binutils
2.42 and rustc 1.95.0 (59807616e). No external crates. Only offline
compilation and static checks run.

```sh
d=research/work-items/RE-001-node115-l1shared-high-visitors
python3 -B "$d/verify.py"
python3 -B -O -m unittest -v tests/test_l1_shared_high_visitors_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Proof of change: Two isolated ThinLTO builds retain the original relocatable
object and linked ELF with emitted relocations. The probe performs no
allocation in these bodies. `bodies.bin` concatenates the actual unlinked
sections in record order, with no operand edits. The verifier checks the one
PC32 at +14 in each section, resolves its symbol to the object literal,
checks the linked relocation expression and reads the literal at the
decoded destination in both ELFs. It verifies both complete FDEs and
the lengths. The node no longer has static text relocation records.
Instruction form establishes its PC-relative addressing.

Runtime logs: [offline.log](offline.log) includes the two-build check,
per-site literal VAs, raw results and corruption tests. [records.json](records.json)
retains linked excerpts and raw difference offsets. The sole masked field
per window spans bytes 14 through 17. **315/375 raw bytes and 315/315
non-relocation bytes match**. The registry retains the original census
evidence for attribution and links this packet through its source and
relocation records. Historical placement evidence remains unchanged.

The matching strings establish diagnostic behavior only. Decoder decisions,
caller-supplied formatters, other placed windows and the component census
remain open. The next comparison should trace the nonce field visitors
through the actual error constructors.
