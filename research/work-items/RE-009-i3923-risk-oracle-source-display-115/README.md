# RE-009 3923: risk Display for the price source {Oracle, Reference} (0x35c2d20)

Node 115 only, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Component: risk.

## Result

One complete .eh_frame FDE, 0x35c2d20..0x35c2d4f (47 bytes), is reproduced by a function compiled from source in
probe/ with Rust 1.95.0: 39 bytes are raw-equal and the 8 bytes of the two PC32 operands resolve to the
rodata literals reference (0x79c421) and oracle (0x79c41b), which replay.py reads back from the node. The replay
scans every FDE of the same length; only this one matches. This packet closes no gate.

## Observations

- The function takes (&Source, &mut Formatter), tests the enum byte and tail-calls the write_str slot (+0x18) of the
  formatter writer vtable with ("reference", 9) for a nonzero byte and ("oracle", 6) for zero.
- It has no direct caller. Its only reference is the function slot 0x64e8c68 in .data.rel.ro, which is read by
  0x366cc80 (risk_mark_clear, RE-007-node115-risk-mark-clear), 0x366d200, 0x366df10 and 0x3d987f0.
- src/node115-risk-mark-clear already models the type as Source { Oracle = 0, Reference = 1 } with
  f.write_str(match ..); that form compiles to a 44-byte branchless body (offline.log), not the node shape.

## Inference

Each arm is write!(f, "literal"): Formatter::write_fmt is inlined, Arguments::as_statically_known_str folds,
and each arm becomes a tail call of the writer write_str. The owner is risk because the risk price code reads the
slot (the owners table had only an inventory lead for abci). The enum name Source is the one of the existing risk
model; the binary does not show the real name.

## Reproduction

    bash research/work-items/RE-009-i3923-risk-oracle-source-display-115/build.sh "$TMPDIR"/sd1
    bash research/work-items/RE-009-i3923-risk-oracle-source-display-115/build.sh "$TMPDIR"/sd2
    python3 -B research/work-items/RE-009-i3923-risk-oracle-source-display-115/replay.py "$TMPDIR"/sd1 "$TMPDIR"/sd2
    python3 -B research/work-items/RE-009-i3923-risk-oracle-source-display-115/replay.py
    python3 -B tools/run_tests.py --only tests/test_i3923_risk_oracle_source_display_115.py

The build is offline (no dependencies). Nothing is executed; the node is read as bytes.
