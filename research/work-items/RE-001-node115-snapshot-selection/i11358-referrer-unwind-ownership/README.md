# RE-001 #11358 · Who owns referrer rows when cleanup unwinds?

Node runtime / foundation / info-api. Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference c383a77378f626e6ca0054b33a1d52264b88b2c7.

## Evidence

Change types: non-ui

Proof of change: RE-001-node115-seven-drop-owners identifies the
0x273bd06 call and RE-001-node115-snapshot-row-drops covers the row
helpers. Sibling i11358-referrer-error-return identifies the object
in the normal call at 0x273bc87. Here the exception tables distinguish
three stages of ownership on that CLI path.

1. The LSDA at 0x23297c covers [0x273bc5b,0x273bc89) with pad
   0x273bcfe. Both 0x273bc6d and 0x273bc87 transfer there on cleanup.
   If the inner 0x14cb7a1 call unwinds, 0x172f84 first selects
   0x14cb7d2 to release the optional byte allocation and outer object
   before Resume. The CLI pad passes rsp+16 to 0x2776b70 and resumes.
   NEG overflows only for the high-bit sentinel. That arm advances
   eight bytes and tail jumps to 0x247cc70. Otherwise the wrapper
   calls 0x24fbeb0 and releases nonzero capacity times 80, including
   via its own 0x2776bba pad.
2. Normal disposal inlines the choice at 0x273bc89. The tree call
   has no local pad. Its value drop at 0x247ccfe has pad 0x247cd20
   passing iterator state to 0x2433140. The deque call at 0x273bca1
   instead lands at 0x273bcd4, which only releases the backing
   allocation when nonempty in capacity. It never restarts row drop.
3. Deque LSDA 0x223968 routes first-span row failures to 0x24fbf7c.
   R12 already points past the attempted row. Remaining rows precede
   a call to 0x24af400 with base and second count, including zero.
   Second-span failures land at 0x24fbf56 using advanced R15. Both
   resume at 0x24fbfa5. Six cleanup calls have action 1 and pads
   calling 0x1680cab. The personality and double-failure outcome
   remain outside this claim.

## Reproduce

Test results: Python 3.12.3 with assertions, Capstone 5.0.7 Intel,
repository root. Static only. Uses sibling storage reader. GNU readelf
2.42 provided FDE offsets via readelf -wf artifacts/node/115/hl-node.
The replay checks CIE zPLR, PC-relative signed four-byte pointers and
ULEB call-site fields. Linked ELF VAs with exclusive ends. File offsets
equal VAs for exception sections, subtract 4096 for text.

~~~sh
p=research/work-items/RE-001-node115-snapshot-selection/i11358-referrer-unwind-ownership
python3 "$p/replay.py" | diff -u "$p/trace.txt" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

Runtime logs: trace.txt records six FDE headers and body hashes,
LSDA headers and complete call-site tables, 41 decoded call sites in
those ranges, instruction slices and controls. Four pad substitutions
and three changes of cleanup stride from 80 to 72 were detected.

## Implementation and comparison

14,161/14,161 synthetic cases match the independent ring expectation
base + 80*((head+i) mod capacity) in logical order, counting the
failing row once. Capacities 0 through 9 cover every valid head
(zero for empty allocation), 63 and 64 use first, second and last.
Every length through capacity includes normal traversal and one
exception at each possible ordinal. This evaluates selected scalar
instructions with opaque row calls and one modeled unwind. Sibling
storage establishes a zero initial head. Wrapped examples test the
helper contract without claiming CLI reachability.

No new Rust build, normalization, registry bytes or acceptance gate.
Controller can annotate node115-i3929-hse-24fbeb0 with the two
referrer cleanup callers. Full tree traversal, exact Rust types,
personality behavior and whole executable remain open. Next trace
the iterator drain at 0x2433140 across node boundaries.
