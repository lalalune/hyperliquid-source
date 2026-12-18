# RE-001 #3929 · Vote value cleanup in two map layouts

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 405038e20e. Eight blank-attribution S3 entries, foundation,
rust-core dependency. Does one pair of map fields explain the different
deallocation strides and cleanup edges in these 276-byte functions?

**Registration after rebase.** Commit 75730c9450 registered the four
104/72-stride extents from RE-001-node115-state-json-readers. Their
comparisons here remain independent cross-checks. Main f62b66a1da also
contains 0x1888ac0 in RE-001-foundation-value-seq and 0x1c5e710 in
RE-001-foundation-vote-value. Those comparisons remain controls here.
Commit e581b217f3 registered 0x24b4bf0 and 0x2781c40. All eight
comparisons remain available here with no additional window credit.

## Reproduce

From the repository root on Linux x86-64 with Python 3, Capstone 5.0.7,
pyelftools 0.33, rustc 1.95.0 and cached locked Cargo inputs, run

```sh
p=research/work-items/RE-001-node115-value-state
python3 -B "$p/census.py" > work/value-state.log
diff -u "$p/offline.log" work/value-state.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

For regeneration use `python3 -B "$p/census.py" --generate`,
refresh the offline log and manifest, stage the packet and run
`make catalogue`. The script builds tikv-jemallocator from the locked
upper-struct-drop-glue harness offline with four jobs. For each probe two fresh Rust
builds share that dependency cache. The selected objects must agree.
See census.py for compiler arguments and census.json for input hashes,
compiler identity, ELF coordinates, original operands and per-edge
checks. No execution of target or probe.

## Observations

ELF VAs, exclusive ends. The first five complete .eh_frame ranges match the
corresponding STT_FUNC lengths, CFI programs after trimming terminal
zero padding, and 36-byte exception tables. The direct edge counts
include tail jumps decoded from the containing FDE.

| Range | Small strides | Incoming | Unwind cleanup | Raw equal | Outside relocations |
| --- | --- | ---: | --- | ---: | ---: |
| 0x188c0f0..0x188c204 | 104,72 | 8 | 0x187db30 | 250/276 | 248/248 |
| 0x1da2280..0x1da2394 | 104,72 | 6 | 0x1d96c80 | 250/276 | 248/248 |
| 0x242fee0..0x242fff4 | 104,72 | 6 | 0x242a680 | 250/276 | 248/248 |
| 0x24adcc0..0x24addd4 | 104,72 | 12 | 0x24ab180 | 248/276 | 248/248 |
| 0x1888ac0..0x1888bd4 | 32,20 | 6 | 0x187ab20 | 250/276 | 248/248 |

* Caller 0x195d870 references `vks` and `hvs` at 0x195e07e and
  0x195e3b7 and calls 0x188c0f0 three times. Caller 0x198fa70
  references the same fields at 0x1990266 and 0x1990546 and calls
  0x1888ac0 three times. The LEAs resolve to 0x5cbb8c and 0x5cbb8f.
* Each body tests the first capacity against the signed minimum with
  negation and an overflow branch. The tree path loops over dying_next
  (0x24444f0 or 0x244be40). The second capacity at +32 selects a
  tail jump to 0x2477960 or 0x24726c0. If iteration unwinds, cleanup
  passes the second field to a separate 43-byte drop, which also
  targets the corresponding tree. All nine distinct helper extents
  match outside relocation fields. No helper registration.
* The two layouts match 11 and 15 FDEs respectively after masking.
  Only the narrow row above is new here. The narrow twin 0x242ed10
  already has a local comparison in RE-002-i3929-harness-same-extent-wave3,
  remove-kv-cleanup-26ad1e0. The other matches are listed in census.json.

## Interpretation and limits

The two field literals and the drop graph support the ValueState
interpretation from RE-008-alt-vote-trackers. The compiled symbols are
core drop_in_place for aggregates of two L1Maps. The probe uses layout
representatives. Exact voter types and the payload meaning remain
unresolved, particularly for copies without direct decoder calls.

With two codegen units and only IntoIter::next retained alongside
the outer drops, the probe emitted 213-byte roots and 893-byte
second-map helpers. Retaining the second BTreeMap drops independently
produced the observed 276 and 845 bytes. The tested ThinLTO configuration
is a probe setting. No production build flag claim.

The five roots have 1,248/1,380 bytes raw equal and 1,240/1,240 equal
outside 35 four-byte PLT32 and GOTPCREL fields with addend -4. No
raw-equal roots. Helpers also use PC32 fields for panic locations.
Checks cover tree navigation paths, lines and columns, GOT bindings
and the resume import. Changed opcode, truncation, swapped strides
and every one-bit root operand redirection are rejected. Indirect
callers, personality resolution, full data identity, helper unwind
and whole-program integration remain open. No gate change.
Next trace the value fields through the two reader implementations
to distinguish voter and payload types beyond their strides.

## Enclosing vote tracker layout

The earlier RE-001-node115-alt-vote-maps probe left 0x1c5e710 open.
At 0x2823794 the node computes row+176 in rdi, then row+304 in r13,
and calls 0x2781c40 at 0x28237a2. This places the destructor at the
128-byte value after the vote action key. The probe in tracker/probe.rs
models a string at +0, a map with 40-byte entries at +24 and a second
map with 32-byte entries at +72. The first map drops its two ring slices
through 0x24af0b0. Each entry contains another map at +8 with 64-byte
values, consistent with a pair of L1Maps. The second map uses a
20-byte address and a u64. Other fields are opaque. Only the layout
is inferred for the two other copies.

| Range | Direct edges in | Unwind cleanup | Raw equal | Outside relocations |
| --- | ---: | --- | ---: | ---: |
| 0x1c5e710..0x1c5e866 | 10 | 0x1c5e4a0 | 295/342 | 290/290 |
| 0x24b4bf0..0x24b4d46 | 8 | 0x24b4bc0 | 291/342 | 290/290 |
| 0x2781c40..0x2781d96 | 4 | 0x2781810 | 290/342 | 290/290 |

At 16 codegen units the default ThinLTO probe emitted 343 bytes,
keeping capacity in r13 across slice drops. Setting the LLVM import
instruction limit to 70 reproduced all three 342-byte symbols' target
extents with the capacity reload. The CFI programs and 52-byte exception
tables agree. Five other masked matches are excluded. All 39 operands
pass binding and redirection checks. The three 39-byte cleanup functions
also qualify, including their tail targets.

Three immediate helpers remain open in this build. The BTreeMap drop
0x2478840 compiles to 194 versus 206 bytes. The slice at 0x24af0b0
differs at 93 non-relocation bytes out of 180 total. The second tree
0x2474d20 differs at 14 out of 845. See tracker_gaps in census.json.
Next isolate the slice drop in a separate compilation unit and test its
unwind path. Across both probes the eight distinct FDEs total 2,124/2,406
raw equal bytes and 2,110/2,110 outside relocation fields. The three
object bodies occupy 894 bytes. No helper or twin is counted again.
