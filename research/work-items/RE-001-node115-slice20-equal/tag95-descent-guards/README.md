# RE-010 #3914 — Which unvisited tag 95 jumps can a cursor take?

Linux x86-64 node #115 l1-shared
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f75d56129dac402e323df9beddc25186d5e9eb1e. MIT.

## Evidence

Change types: non-ui

Proof of change: tag95-records missed six pre-error jumps in equality.
Repeat on order and both independently built Rust symbols. From root
run `bash research/work-items/RE-001-node115-slice20-equal/tag95-descent-guards/check.sh`.
Runtime logs: offline.log gives versions, hashes, FDEs, guard bytes,
new paths and residuals. Static target only. Synthetic Rust runners.
Target ELF text offsets subtract 4096. Compiler PCs are hypothetical,
aligned to the target ends as in tag95-native-edges and tag95-order-edges.
The direct calls at 0x4e07b61 and 0x4e02e2d are checked in sibling
tag95-final-descent. No indirect entry to an interior block assumed.

## Implementation and comparison

Test results: 2387 stress states per pair agree through return or
first panic call. Add four queue combinations with exhausted first
span and second span [0,64) on one side. This synthetic null start
never becomes a Rust reference. Left null versus empty is treated
as exhaustion. Empty versus right null with distinct endpoints
still observes a remaining span. Equality bytes 1,0,0,0 and order
bytes 0,255,1,255 agree on target and compiler in logged order.
This asymmetry concerns malformed cursor images only.

Target coverage rises 383 to 385 of 398 and 398 to 400 of 415.
Compiler rises 375 to 377 of 387 and 390 to 392 of 405. The
remaining pre-error non-padding instructions are four jumps per
target and two per compiler body. Each of the first four descent
sites checks a nonzero 64-bit height, then branches on zero low
three bits. Validate direct predecessor sets and unchanged height
through the unsigned comparison against eight. Exhausting 0..7
leaves no possible failing input. Target JAE skips an unconditional
jump in all eight cases. Both compiler images instead use JB in
two cases, eliminating the extra jump. The fifth descent shares
a join and is deliberately outside this argument. Dropping the
nonzero check, changing 7 to 6 or raising 8 to 9 admits 0, 1 or
8 respectively at each site (48 predicate controls). Other unvisited
instructions are padding, post-call jumps and traps.

The earlier native edge replay failed its root-only dependency
lookup for 0x1680c10 (entry in dep-rust-core-01.json). Here bind
the equality object body by hash and place only four GOTPCREL
calls at 0x64df830 using S-P-4. Location references are unused
before stopping. Order reuses the sibling placement and sign-only
memcmp evaluator. No masks or new dependency identity. Duplicate
objects and two replay logs agree after remapping the model runner's
temporary source path, which initially changed its executable hash.
Full extents still differ. No registration or gate. Next compare
the duplicated length checks following the two initial descents.
