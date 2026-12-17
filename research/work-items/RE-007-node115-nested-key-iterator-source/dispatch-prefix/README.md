# RE-007 #3916 filtered dispatch from four callers

Risk, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 933d4cb097d92054d758f3a612c218c8e1a1d9ff. Which cursors actually
reach the filtered collectors and how do their callers consume rows?

## Reproduce

From root with fresh work directories on Linux x86-64. Only the independent
Rust probe executes. Python interprets static bytes. Tool versions and
inputs in results.txt. No added Cargo dependencies.

```bash
set -eo pipefail
q=research/work-items/RE-007-node115-nested-key-iterator-source/dispatch-prefix
bash "$q/replay.sh" work/dispatch1 | diff - "$q/results.txt"
bash "$q/replay.sh" work/dispatch2 | diff - "$q/results.txt"
cargo test --offline --locked --manifest-path src/node115-oracle-nested-keys/Cargo.toml
```

## Evidence

Change types: non-ui

Proof of change: Earlier fixtures constructed cursors directly. Here each
caller constructs a cursor from the map at RDI+56 (tree marker 2^63 or
ring capacity), points selection at saved RSI and initializes active and
supplement tags to 3. The collector receives stack offsets +0xa0 (result)
and +0x118 (cursor). Each hit yields one call with original RDI, address
pointer, key at row+24, pointer to a freshly stored 2^63+1 word and the
original RDX and RCX in R8 and R9. The 32-byte row stride excludes four
padding bytes from the compared payload. Empty results skip dispatch.

| Caller ELF VA | Collector at +0x12c | Direct helper at +0x1bb and +0x50b |
| --- | --- | --- |
| 0x5a164d0 | 0x5b90730 | 0x5a17dd0 |
| 0x5a16b10 | 0x5b918f0 | 0x5a18550 |
| 0x5a17150 | 0x5b90730 | 0x5a18190 |
| 0x5a17790 | 0x5b918f0 | 0x5a18840 |

Each complete .eh_frame extent is 1594 bytes and decodes to 356
instructions. Comparing target siblings excludes only 13 four-byte call
operands per body. All other 1542 bytes agree. Independently resolving
every operand gives ten common edges by destination or RIP slot plus
the three calls above. The final direct edge is an unwind PLT entry.
Raw bodies, slots, relocations and address-specific differences are in
results.txt. This comparison is between target functions only.

Test results: Two optimized builds agreed. Three crate tests passed.
Across 80 fixtures per caller the Rust Walk snapshot in probe.rs matched
all 532 dispatches per caller through +0x1e2 exclusive, including order,
tag initialization and forwarded arguments. Five outer sizes (0 through
11 sampled), two outer representations, alternating child layouts and
four selection words exercise empty, wrapped, miss, hit and moving growth
paths. Changing the key displacement from 24 to 16 fails all four
callers. The visit hook poisons the source map header and clears the
tag word after reading it. Rust clears the map on each visit. These
changes test snapshot independence and repeated initialization.

Runtime logs: results.txt contains sample traces and per-caller SHA-256
over every stripped Rust line plus newline after exact comparison.
Allocation and copy use collector-growth contracts. The sized free hook
checks pointer, allocation size and zero flags.

## Limits

Successful static paths only. The later phase, callback internals,
allocation failures and unwind behavior are outside the differential.
The Rust probe models the prefix only. No compiled identity, gate or
registration requested. Next decode the input to the second visit at
+0x50b and distinguish its tag and row source from the filtered batch.
