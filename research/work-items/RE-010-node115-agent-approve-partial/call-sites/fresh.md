# RE-010 #3914 · Identifying the linked approval calls

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `8b21ea67aca459aadca3e7866953a5f324ad48b1`.

The primary probe changed eight of the ten previously observed calls.
The named probe changed five calls but produced a different digest.
Both failed after the instruction comparisons. [The earlier check](check.py)
still requires the three exact historical links. A bare byte string cannot
establish the identity of a new link.

## Fresh probe ELF evidence

[The fresh check](approval_links.py) uses the same ten primary and five
named instruction starts. It pairs calls by instruction ordinal in the
pinned #115 FDE and original probe. For example, named probe +0xf3
corresponds to node +0xfc, whose E8 reaches `0x3ee6c20`.

For E8, the helper must have a unique address in probe `.text` matching
the full Rust symbol stem, linked size and exact prefix read from #115.
The legacy Rust hash and the decimal LLVM suffix on `find` can vary.
The prefixes end on instruction boundaries. Two examples distinguish
real alternatives with the same stem and width.

| Native helper | Probe size | Common prefix | Difference from the other specialization |
| --- | ---: | ---: | --- |
| `0x4716d90`, `get` | 205 | 108 | +0x26 and +0x36 read key parts at +0x28 and +0x38. The other uses +0x20 and +0x30. |
| `0x3ee6c20`, `find` | 300 | 223 | +0x8b multiplies by 56. The other shifts by six for a 64-byte stride. |

The linked `insert_full` sizes of 1,023, 1,024 and 1,145 bytes correspond
to node FDEs of 1,025, 1,026 and 1,147 bytes. `insert_unique` is 1,017 vs
1,018. These checks identify the intended calls only. Helper equivalence,
including the stand-in seconds conversion, remains open.

For each of the four primary FF 15 operands, the verifier checks the
native slot and addend. The fresh probe must have one matching helper
and one aligned `.got` slot with exactly one `R_X86_64_RELATIVE` to it.
The four-byte signed operand must resolve to that exact slot. Every other
byte, including each opcode and every fixed call, must match the archive.
All old and fresh call destinations still pair one-to-one.

## Evidence

- Change types include offline RE-010 comparison and tests.
- [Original failures and fresh results](fresh.log) cover four independent
  paths, two clean locked offline Rust 1.95.0 builds per probe at each
  path and only synthetic probe execution. No node was executed.
- The [controls](check_fresh.py) flip one bit at each byte, redirect to
  the actual other specialization and check for missing, renamed,
  ambiguous and incorrect helpers. Each movable slot is also redirected
  and duplicated independently.
- Both results remain partial. Primary has 226/230 identical instructions
  with the original four differences. Named has 290/397, or 390/397 with
  its original stack adjustment, and all seven residual differences.
  The saved comparisons, probe bodies and registry are unchanged.

Run from the repository root with Capstone 5.0.7 and cached Rust 1.95.0.

~~~~sh
a=research/work-items/RE-010-node115-agent-approve-partial
b=research/work-items/RE-010-node115-agent-named-approve-partial
python3 -B "$a/call-sites/check.py"
for p in "$a" "$b"; do python3 -B "$p/verify.py" --self-test; done
python3 -B -m unittest discover -s tests -p 'test_l1_shared_agent*approve_partial_115.py'
~~~~
