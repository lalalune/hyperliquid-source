# RE-008 #3926 — membership and monotone update on two adjacent consensus maps

Linux x86-64 node #115, ELF VAs, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `consensus`. Source baseline `9acb202e982ee65cee82399439ac4a9204af4cfa`.
The owned inventory listed both as caller-only. This packet compares two complete
FDEs and follows their two different deque searches through compiled Rust.
Only the two callers receive new comparison windows. No gate change.

## Evidence

The FDE [0x2e098e0,0x2e11140) references location 0x6451b88 at 0x2e0ab42,
resolving to `node/src/consensus/state.rs` line 550 column 17. Three FF 15 calls
in it use an owner pointer plus 0x538 (LEAs at 0x2e0b971, 0x2e0e252 and
0x2e0e56b). The same offset feeds the ratio producer through 0x64e8718 at
0x2e0a7f5, as documented in RE-008-node115-latency-ema-projection.
The names heartbeat, counter and pair are inferences. The source line
identifies the caller context only.

| Call | RELATIVE slot | Target FDE, end exclusive | Observation |
|---|---|---|---|
| 0x2e0b983 | 0x64e8740 | 0x5a719f0..0x5a71a92 | Tests membership of RSI in the map at +0x108 |
| 0x2e0e261 | 0x64e8750 | 0x5a718e0..0x5a719ef | Writes the +0x108 map, comparison incomplete |
| 0x2e0e596 | 0x64e8758 | 0x5a71730..0x5a718db | Conditionally inserts into the map at +0x128 |

At 0x5a719f7 the subtraction from zero overflows only for word
0x8000000000000000, selecting tree traversal. Null root and exhausted
depth return false. The tree compares unsigned 8-byte keys with count at
+0x272 and child pointers from +0x278. Equality reaches 0x5a71a8a.
The other representation calls 0x57f8890 with the stack key at 0x5a71a7d,
then tests RAX for zero. Its 56-byte element stride fits a 48-byte value.

At 0x5a71765 the same sentinel selects a tree with 20-byte keys from
+0x110, count at +0x1ee and children from +0x1f0. The indirect comparator
at 0x5a717e1 uses the memcmp pointer loaded at 0x5a71793. The deque path
calls 0x57f6cd0 at 0x5a7183e, checks the miss bit and index against length,
then wraps the index and uses stride 48 with the value at +24.
On either hit the unsigned compare at 0x5a7187a reads value+16.
The JAE at 0x5a7187e goes to the false return if stored >= incoming.
Thus equal values, including two zeroes or two u64 maxima, are rejected.
No incoming value exceeds a stored maximum. A missing key bypasses this
comparison even for incoming zero. The true path stages RDX at value+16
and RCX/R8 at +0/+8, copies the key, calls 0x4dd1ce0 at 0x5a718be and
returns true on normal return. The two extra words have no asserted meaning.

## Implementation and comparison

The model uses the locked latency-status probe's base crate, including
`RE-001-node115-alt-l1map-insert/src/l1_map.rs` (SHA-256
`8087be9b423cbe06beaa27b59cb284ce3a44748ba2c06e923956386818ab8ab2`).
Its Cargo.lock SHA-256 is
`1e6b730935ac37c4f3fc0eb81f3107f60adf88d9889fc6e8fe601cc9b1c97899`.
The one-expression row constructor yielded 428 bytes. Constructing the
counter before assigning the pair recovers the 427-byte body. The zero
initializer for the pair is dead in optimized code.

| FDE | Raw equal | Equal outside object relocation fields | Fields (byte offsets) |
|---|---:|---:|---|
| 0x5a71730 | 416/427 | 415/415 | GOTPCREL 102, PLT32 271 and 399 |
| 0x5a719f0 | 158/162 | 158/158 | PLT32 142 |
| 0x57f6cd0 (existing) | 494/509 | 489/489 | GOTPCREL 68, 232, 282, 408, 462 |
| 0x57f8890 (existing) | 283/283 | 283/283 | none |

All fields are four bytes with addend -4. The verifier checks object
symbols, linked references, target destinations and both memcmp GLOB_DAT
bindings (node slot 0x64dfb50). Placing those fields reproduces all four
bodies. Object and linked frame ranges, CIE, CFA including padding and
exception metadata agree with the target. No LSDA or vtable is required
in these four extents. The two searches already have rust-alloc credit.
The object bodies of the two new functions are retained in `bodies.bin`.
`census.json` records all raw differences, destinations and the failed
comparisons. Mutation controls flip one bit per byte, checking the
destination separately inside each mask. A short body fails. Allowing
equal counters still produces 427 bytes but changes JAE to JBE with a
different target and fails the comparison.

## Reproduce

From the repository root on Linux x86-64, rustc 1.95.0 (59807616e),
LLVM 22.1.2, Python 3.12.3, pyelftools 0.33. The script pins the flags,
uses offline vendored dependencies, compiles the independent probes and
never runs them or the capture.

```sh
d=research/work-items/RE-008-i3926-heartbeat-maps-5a71730
for i in 1 2; do
  bash "$d/build.sh" work/clean14-$i
  python3 -B "$d/census.py" work/clean14-$i > work/maps14-$i.log
  cmp "$d/offline.log" work/maps14-$i.log
done
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -Mintel -d --start-address=0x5a71730 --stop-address=0x5a71a92 artifacts/node/115/hl-node
objdump -Mintel -d --start-address=0x2e098e0 --stop-address=0x2e11140 artifacts/node/115/hl-node
```

## Results and limitations

Two of two selected callers qualify after relocation, zero raw-identical.
The adjacent writer and the insertion helper remain unmatched. The writer
produces 155 vs 271 bytes and calls out for tree drop where the node has
a loop calling 0x51df460. Its time and nested types are provisional.
The update's insertion destination is bound, but its rebuilt implementation
is 1342 vs 1361 bytes with different unwind data. Runtime libc selection,
full owner layout, upstream payload meanings and whole-component identity
remain unresolved. Next compare the writer with the tree destructor
inlined while keeping its iterator step out of line.
