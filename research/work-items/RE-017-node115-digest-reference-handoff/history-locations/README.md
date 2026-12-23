# RE-009 #3923 ABCI history iterator panic handoff

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at ff0435bd7c19baa6f93e6063e628a1d1d7dfcad6. Static ELF VAs.

## Reproduce

From repository root with work/ present, Python 3.12, Capstone 5.0.7,
binutils 2.42 and rustc 1.95.0 including the Linux x86-64 core rlib.

    q=research/work-items/RE-017-node115-digest-reference-handoff/history-locations
    python3 -B "$q/check.py" | diff -u "$q/results.log" -

## Evidence

Change types: non-ui
Runtime logs: results.log records the decoded references, RELATIVE
addends, Rust object records, FDE bytes and comparisons. No captured
execution. Rust library code and strings retain upstream terms.
Proof of change: ../history-iterators left both panic data destinations
and the indirect helper chain unresolved. Both Rust iterator sections
agree between clean builds using that packet's flags and layout.rs.
The probe follows their actual PC32, R_X86_64_64 and GOTPCREL records
rather than assigning source lines by function name.

For both 0x51dfbc0 and 0x51dda90, a discriminator other than 1
at +0x22 takes +0x39b to navigate.rs line 198 column 39.
A null parent at +0x200 takes +0x373 through sized release then
+0x38c to line 600 column 48. The two 24-byte Location records at
0x64a37a8 and 0x64a36e8 agree raw including the zero pointer fields.
Each target RELATIVE points to 0x43a956, matching the Rust object
string at addend zero (95 bytes plus NUL). The common unwrap message
at 0x46e992 matches 43 bytes. Total 187 distinct raw data bytes.

## Implementation and comparison

Test results: the installed libcore object supplies the three complete
FDE comparisons below. Each four-byte PC32 or GOTPCREL field with
addend -4 is cleared only after destination validation. No other masks.

| Target | Entry slot | Raw equal | After RELA | Cleared offsets |
| --- | --- | --- | --- | --- |
| 0x1680c10 unwrap_failed | 0x64df830 | 17/25 | 25/25 | 10, 21 |
| 0x1680e60 panic | 0x64df730 | 14/18 | 18/18 | 14 |
| 0x1680e80 panic_fmt | 0x64df6b8 | 40/44 | 44/44 | 40 |

The first moves the Location pointer into rdx. The second encodes
the length as twice 43 plus one. The third stores the location at
rbp-32 and calls via 0x64e1f30 to 0x5c826c0, the next FDE.
Controls flip one bit per byte of compared data and normalized code,
change six decoded references and perturb RELATIVE slots and addends.

## Results and limitations

Zero raw, three normalized-only, zero unmatched helper bodies. All
three are existing foundation windows. No registration or gate.
The evidence links history iterator branches to these helpers and
does not change the two unmatched iterator results. Runtime panic
behavior and propagation beyond rust_begin_unwind remain open.
Next compare the history caller's cleanup path with the release
helper selected at 0x64df4a0 on the null-parent branch.
