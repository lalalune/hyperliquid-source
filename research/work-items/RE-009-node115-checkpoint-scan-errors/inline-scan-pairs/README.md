# RE-009 #3910 inline checkpoint selector call and unwind comparison

Storage. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base ef6761c299eb657ba07875d8dbe920b6a3b829c3. Static ELF VAs throughout.
See the adjacent unwind-ownership packet for the separate vector-returning
scan and the checkpoint-home-selection packet for the marker predicates.

## Evidence

Change types: non-ui

Proof of change: The two inline exact selectors at 0x25d3f20 and 0x59ffa30
previously had selected marker and lookup edges. Comparing complete 3467-byte
FDEs finds 391 differing bytes in 102 decoded RIP or branch displacement
fields. 79 resolve to identical addresses. The remaining 23 references
lead to 14 distinct code pairs and two Rust location pairs, including
db/src/db_home.rs line 21 column 24. All 14 immediate code pairs also
differ only within such fields. The log retains both instructions and
destinations for each difference. This is a target-to-target comparison,
with no source normalization or new window registration.

The LSDA headers and call-site tables at 0x228560 and 0x3e3190 match
across 195 bytes each. All 32 rows and 52 covered calls per body agree
in relative routing. Both marker checks, accepted row growth and two
nested cleanup failure edges have corresponding landing pads. The three
direct cleanup transfers starting at 0x25d4c5c and 0x5a0076c reach
six existing raw-equal registered Rust bodies (880 bytes, zero masks)
for the row vector, path vector and tree. Names infer roles from the scan
layout. The replay reads existing linked outputs without rebuilding.

The three diagnostic paths converge on 0x2a02000 versus 0x4ece230.
Following 0x2a02041 versus 0x4ece271 reaches another matching instruction
shape. At 0x2a02144 versus 0x4ece334 that pattern breaks. Callees
0x29e1900 and 0x4e4e1f0 have extents 159 and 90. Transitive equivalence
is unresolved. Other second-layer data, identical instruction bytes with
potentially different PC-relative meaning, indirect dispatch, LSDA type
information, payload validation and full gates remain open. Next inspect
those unequal callees for differences in diagnostic cleanup.

Test results: PASS. Run from root using Python and Capstone versions in log.

```sh
q=research/work-items/RE-009-node115-checkpoint-scan-errors/inline-scan-pairs
python3 -B "$q/pairs.py" | diff -u "$q/offline.log" -
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [Offline comparison](offline.log). Three redirected cleanup
calls and three call-to-jump corruptions rejected. No captured execution.
