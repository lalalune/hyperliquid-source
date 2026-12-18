# RE-006 #3915: complete spot TWAP slice collector candidate

Component: orderbook. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Snapshot: `e1809c5c0c0feef690aaab3cecda7ae7914f8964`.
Independent MIT Rust; static observations plus a complete candidate with explicit
external helper contracts. No target execution, identity credit or gate change.

## New recovery and overlap

Recover the collector FDE **0x5b2fd20..0x5b30155**, including normal and unwind
paths. Previously due-batch named this dispatch edge, while result-reducer left
it external. The removed-order collector at 0x5b83370 consumes different records.
Earlier drain-native work is excluded despite absence from this snapshot.
All 151 registered byte-window shards were searched: no containing window for
this collector. `selection.json` pins focused ownership and empty seed records.
No registered source, prior packet or registry changes. No historical git object
is needed. The candidate has no dependencies on mutable shared crate sources.

`candidate.rs` consumes an owned iterator, advances before callbacks, filters
exactly qword tag 2, publishes a fresh vector of 112-byte rows, and implements
input/output release through Rust drop guards. Six external helper symbols
remain contracts; their bodies are not recovered here.

## Original observations

Coordinates are ELF VAs, upper bounds exclusive. Replay checks the full target
digest, actual FDE/CIE/LSDA records, all 220 instruction boundaries, every direct
branch, all calls and relevant dynamic relocations. `native.txt` is complete
bounded raw disassembly; `native.json` retains its digest, call table and caller.
No complete incoming-xref census is claimed.

* Drain FDE 0x5a15720..0x5a15bad calls this collector at 0x5a15b6d.
* The 80-byte descriptor contains allocation +0, cursor +8, capacity +16,
  end +24 and 48 context bytes. Input rows are 32 bytes. Callback 0x5a31640
  receives a copied row and pointer to a context pointer. Cursor advances
  before the callback, including when it unwinds.
* Results are 112 bytes; only first-qword value 2 is skipped. Empty/all-skipped
  output is capacity 0, pointer 8, length 0. Nonzero input capacity is released
  even when cursor was initially at end.
* First acceptance allocates 448 bytes (four rows), writes the row, publishes
  length 1, then copies the full iterator to local storage. Later cursor/context
  changes affect that copy. The supplied descriptor stops after first acceptance
  but its allocation is consumed: it must not be reused or dropped again.
* Later acceptance grows iff length equals capacity, with arguments current
  length, reserve-one, alignment 8 and size 112. Row copy precedes length update.
* Normal return releases input capacity*32 with flags 0 before publishing the
  output triple. No result-element destructor is called in this FDE.
* First-callback unwind lands at 0x5b30132; allocation-error unwind reaches it
  through 0x5b300fe. These release input only. Later-callback unwind lands at
  0x5b30100; grow reaches it through 0x5b300fc. These release input, then output
  capacity*112, then resume. `cleanup.json` records all capacity alternatives.
  The allocator call itself has no local LSDA row.

## Implementation and comparison

Rust 1.95.0, edition 2021, opt-level 3, panic=unwind, direct object build;
no Cargo graph or external Rust crates. `comparison.json` records two equal
fresh compiler bodies/relocation lists and proposed native helper bindings.
**831 candidate bytes versus 1,077 native bytes: extent mismatch, raw unequal.**
No alignment score, padding, truncation or masks. `candidate.txt` retains raw
compiler disassembly; replay compiles from source rather than a body fixture.

All nine compiler relocations are checked against decoded operands. Slice loads
RBP from GOT at +0x32, used by calls +0x78/+0x21e; replay checks intervening RBP
preservation. Other relocations sit on call instructions. Six symbol bindings:
slice -> 0x5a31640; grow -> 0x5963a10; allocate -> RELATIVE slot 0x64df480 /
0x6355830; release -> slot 0x64df4a0 / 0x635de30; allocation_error -> slot
0x64df498 / 0x141e264; _Unwind_Resume -> PLT 0x63f0a50. These are proposed
ABI-compatible bindings, **not linked helper closure**. Wrapper signature,
complete source identity and unwind identity are unproven. No vtable or extra
data relocation occurs in the candidate body; exception metadata/personality
are compiler generated and unmatched.

Five tests pass at opt-level 0 and 3: 1,023 skip/value patterns, 642 callback
unwind cases, seven sentinel/spare-capacity cases, two allocation/growth failure
cases, and layout assertions. They check every payload word/order, visited IDs,
supplied cursor/context, empty pointer, input release, unwind release order and
untouched output on failure. Harness grow doubles capacity; this policy is not
attributed to the target. Tests execute only authored Rust against statically
recovered contracts, not captured code or a target execution oracle.

Twenty-nine decoded-instruction corruptions bypass digest guards and must fail
selected obligations. Five compiled mutants (first/later skip tag, suppressed
input release, first payload and empty pointer) fail unchanged tests.
`authoring-negative.txt` preserves initial oracle, LSDA-pad and relocation-form
mistakes and corrections. No control was disabled to obtain passing results.

## Replay and remaining gaps

From repository root with authenticated target, installed offline Python
Capstone/pyelftools, binutils and rustc 1.95.0:

```sh
python3 research/work-items/RE-006-i3915-orderbook-rebuild-slice-collector/replay.py
(cd research/work-items/RE-006-i3915-orderbook-rebuild-slice-collector && sha256sum -c MANIFEST.sha256)
```

Replay requires no arguments, verifies packet and individual supporting-parser
hashes, builds in temporary ignored work directories, and needs no network.
`--capture` explicitly regenerates observations. Two parser files are individually
pinned in inputs.json. No machine-specific Cargo path, mutable registry hash or
prior packet is required. Two isolated absolute-path replays, exact checks and
tool versions are retained in validation.json.

Valid exclusively owned descriptors and correct allocation sizes are required.
Allocate/release are non-unwinding; callback must initialize its row. Corrupt
raw pointers/counts are outside the unsafe ABI. Callback payload ownership and
meaning, matcher semantics, helper bodies, context aliasing outside this contract,
full unwind/ABI identity and node integration remain open. Next: establish the
112-byte callback row's mapping into the matcher/result adapter.

`make doctor verify` and `make reproduce` passed. Final verification is recorded
in validation.json. Full test shards and catalogue integration remain owned by
the coordinator. No full-component completion claim.
