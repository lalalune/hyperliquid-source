# RE-011 #3918 When does paired pricing replace 0x0808 local pricing?

Component evm, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 14446d48a93ed3952ba47dfa780469a9e1fc1ef2.

## Reproduce

From repository root at the packet revision with unchanged src/evm/Cargo.lock
and tool versions in offline.log

```sh
q=research/work-items/RE-011-i3918-precompile-routing/spot-paired-price
bash "$q/replay.sh" >/tmp/paired.log && diff -u "$q/offline.log" /tmp/paired.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui
Test results: 20 tests and 40000/40000 synthetic ABI outputs per debug and release build.
Proof of change: src/evm/src/precompiles.rs adds SpotReadState::spot_price for execute_spot_read_precompile. The previous local median of 50 becomes 27 in src/evm/tests/spot_pair.rs with the paired book. A set hit, ambiguous mapping, missing reverse entry, invalid last or extreme signed level restores 50.
Runtime logs: offline.log retains raw disassembly, ELF VA bounds from FDEs, relative relocations, fixture hash and results. Only offline Rust ran.

- 0x38e387a calls 0x3c11570. Equality in the token tree at
  +0x210 branches directly to 0x3c1184d. Otherwise both token to pair
  and pair record lookups must succeed. The fallback calls 0x38d2790
  on the original 288-byte book (see ../spot-book-median).
- 0x3c11754 calls 0x3c4a9b0. Both 32-byte member views pass
  through 0x469f430. Each requires a singleton spot, takes the
  magnitudes from the two book sides (see ../spot-book-containers),
  and compares its index against the requested spot at 0x469f72a.
  Other books convert nonzero levels via 0x3c06980 and store the
  results in reverse order at 0x469f7ad. See ../spot-complement.
  0x3c4ab91..0x3c4abd4 combines first sides by unsigned maximum
  and second sides by minimum ignoring absent zeros. Error byte 1
  in the result discriminant selects local pricing.
- 0x3c11785 calls 0x3c059f0. Both spots must be unique and one
  must equal the query. 0x46deb90 loads +0x108 from each book
  and converts even zero for the other book. Failure clears the
  first returned qword. 0x3c1178b also rejects a successful first
  raw price of zero. A second raw zero survives.
- At 0x3c117d5 the iterator uses stack ranges [0x20,0x30) and
  [0x30,0x40). 0x3dd6a60 skips zero levels, then stores two copies
  and a count of two. The continuation repeats at 0x3dd6d0d.
  Stored prices enter once each without filtering at 0x3dd69db
  or 0x3dd6e0a. The even median at 0x452afc7 uses AND plus
  half XOR after unsigned sorting. Zero routes back to local pricing.

## Comparison and limits

vectors.py checks target branches, weights, result registers and
conversion constant at .text VA minus 4096. Python uses widened
arithmetic on 20000 ordered fixtures including absent sides, both
orientations, signed extremes and threshold neighbors. oracle.rs
checks direct and encoded inputs at 3112 gas. Initial test compilation
hit E0716 on temporary vectors, fixed by binding the fixture arrays.

These are static semantic inferences on complete, consistent snapshots.
Maps and the exclusion set are supplied logically. Missing peer data
uses local pricing as adapter policy. Error processing may short circuit
earlier than native calls. No native panic, allocation, hash probing,
binary match, normalization mask, registration or gate claimed.
Next recover the exclusion set directly from the state snapshot.
