# RE-009 #3910 · Which checkpoint scanner objects survive to each unwind?

Storage, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 2c57ee4ff4ebea44ad8679067c67c24ba5f32cf4. Static ELF VAs.

## Evidence

[Partial map cleanup](../clone-cleanup/README.md) established the
recursive callee. This follows exceptions across the scanner call
boundary. The target tables distinguish object lifetimes that the
[direct call list](../records.json) alone could not establish.

| Scanner FDE range | LSDA | Bytes | Regions | Clone landing | Split and marker landing |
|---|---|---:|---:|---|---|
| 0x25d3f20..0x25d4cab | 0x228560 | 200 | 32 | 0x25d4c70 | 0x25d4c3a |
| 0x59ffa30..0x5a007bb | 0x3e3190 | 200 | 32 | 0x5a00780 | 0x5a0074a |
| 0x4468e30..0x44699c0 | 0x33a71c | 156 | 25 | 0x4469985 | 0x446994f |

With optional sized frees omitted, all paths through each landing pad
give the following ordered direct calls before unwind resume.

* Subtree clone releases only the outer directory set in the caller.
  The partial map is handled separately inside the callee.
* Split and marker release accepted rows, paths and then the set.
* The three error message sites in increasing VA order release none
  of these objects, all three, then just paths and set respectively.
  None of the four destructive iterator calls re-enters set cleanup.
* Vector destructor calls have no call-site entry. Resume has an
  explicit zero landing. A second exception from set cleanup selects
  action 1 and reaches the panic-in-cleanup slot 0x64df4c0 pointing
  to 0x1680cab. The selectors also have this edge at indirect calls
  0x25d4bef and 0x5a006ff. The standalone scan has only one such edge.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3 and Capstone 5.0.7

```sh
p=research/work-items/RE-009-node115-checkpoint-scan-calls/scan-landings
python3 -B "$p/trace.py" >work/i3910-landings.log
cmp "$p/offline.log" work/i3910-landings.log
```

## Implementation and comparison

Change types: non-ui
Test results: All three target body digests and FDE extents checked.
The 200-byte selector tables agree exactly, the standalone differs.
Header, length, encoding, call-table size and tail mutations rejected
for each of the three tables. No target execution.
Proof of change: All 89 half-open regions checked at instruction
boundaries. All 42 direct calls checked against actual E8 operands,
including six absent and three explicit zero landing entries.
Runtime logs: [Raw offline trace](offline.log) includes full tables,
landing tails, branch alternatives, direct calls and covered call PCs.

## Limits

Static control flow assuming cleanup calls return normally. Optional
free branches are enumerated without proving feasible combinations.
The indirect object type and runtime exception frequency are unknown.
No new Rust body, masks, coverage registration or gate requested.
Next identify the indirect cleanup receiver unique to the selectors.
