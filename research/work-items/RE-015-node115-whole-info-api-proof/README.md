# RE-015 #3921 · Service cancellation on Linux x86-64 node #115

Target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `b7afab26968638c5f50e58fd5f8796fe725a398a`. Only this packet changes.

## Evidence

- Change types: non-ui
- Test results: [offline.log](offline.log) records the clean-room compiler comparison and four rejected mutations. Replay from the repository root with the commands below.
- Proof of change: the missing service destructor and two failed same-size Rayon comparisons now have full FDE matches from the same Rust object as each other. The existing batch 11 harness supplies the source. No new Rust or catalogue edits.
- Runtime logs: static offline only, [offline.log](offline.log). No target execution.

```sh
p=research/work-items/RE-015-node115-whole-info-api-proof
python3 "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use Linux AMD64, rustc +1.95.0, Capstone and pyelftools as recorded. The verifier uses
the locked offline batch 11 release build with two jobs, RUSTFLAGS=--cap-lints=allow
and save-temps under work/whole-info-build. Cargo may reuse its own outputs on replay.
It checks batch 11 source digests and replays the prior handler and poll comparisons
from batches 10 and 11. The new comparisons read compiler ELF sections directly.

## Registration candidates

| FDE, end exclusive | Rebuilt drop glue | Raw equal | Four-byte fields | Equal after placement |
| --- | --- | ---: | ---: | ---: |
| 0x29ebca0..0x29ebd83 | Service::handle | 185/227 | 11 | 227 |
| 0x29e9b80..0x29e9c0a | Service::user_role | 126/138 | 3 | 138 |
| 0x29e9c80..0x29e9d09 | Service::auction | 125/137 | 3 | 137 |

The first is unregistered. Review the latter two for replacement of foundation
`node115-i3929-hse-29e9b80` and `node115-i3929-hse-29e9c80` (122/138 and
116/137 raw, both unqualified). Preserve the old negatives. The other five
comparisons corroborate dependencies already covered, including the shared
boxed future destructor. No additional byte credit for those five.

## Observations and interpretation

The HTTP handler's call at 0x2e412fd targets 0x29ebca0. It switches on the
byte at +0xb3, with values above 55 returning directly. The 56 signed entries
at 0x600a70 lead to the same instruction boundaries as the compiler's table.
The poll body at 0x29738e0 independently references all six first-level
helpers. The drop code uses tail jumps as well as calls, so the mapped row's
single internal E8 callee misses the specialized drops. The two nonzero
landing pads clear +0xc8 or +0xc9 and +0xc5..+0xc6 before resuming unwind.
The shared destinations, compiler symbols and cleanup paths support the
service cancellation interpretation. Rust names and original types remain inferred.

The verifier parses actual .eh_frame records, checks conditional edges and both
jump tables (including 44 request-drop entries at 0x600e60), and compares 16
decoded LSDA call-site rows. It follows combined to the reply destructor at
0x29f2e20. Across eight FDEs, 1,253/1,411 bytes agree raw. Only the 41 ELF
PC32, PLT32 and GOTPCREL fields are masked for qualification. Each log triple
gives decimal offset and kind followed by hex destination. Applying S+A-P with
fixed section, PLT and GOT placements yields 1,411/1,411 with no masks or
target-byte copying. The allocator slot has a RELATIVE relocation to 0x635de30.
The unwind PLT jump resolves to the named import. Controls flip an opcode, a
tail displacement, a table entry and an LSDA offset after authentication.

## Remaining identity limits

The mapped hypotheses overlap 417 info-api windows and two other full windows
(0x2eb1d90 foundation, 0x44e9f40 fees). At the tested base 150 rows totaling
310,581 bytes lack full windows, including 47 based only on neighboring bodies.
This is not an ownership denominator. The map also excludes shared helpers,
including the two failed Rayon candidates above. Catalogue context may change
after integration.

The boxed helper at 0x29e1c90 calls through slot zero. For the 48 batch 11
query vtables, RELATIVE relocations at +0 and +24 give ten distinct drop and
48 poll FDEs. All 48 polls have qualified catalogue comparisons. Four drop
targets still lack them, 0x29ecf10, 0x29ef5f0, 0x29f0250 and 0x29f1580.
This does not establish every runtime vtable or compare their entire contents.
Query stand-ins, transitive dependencies, allocator internals, full unwind
metadata, remaining response serializers and whole-ELF layout remain open.
No gate change.
