# Oracle entry timestamp subtraction on node 115

HL115-054 / RE-001. Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Source base `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`. [#2141](https://github.com/lalalune/hyperliquid-source/pull/2141) traced the threshold branch assuming a helper-returned signed pair. [The entry lifecycle](../RE-001-node115-oracle-entry-lifecycle/README.md) establishes the first/latest writes but stops before duration conversion. [The latency packet](../RE-001-node115-latency-projection/README.md) also stopped at the pair provider. This packet resolves that provider from the original artifact and runs its result through the persisted oracle entry.

## Machine observations

At 0x366fb20 the second argument points to entry+8 (first). The optional copy at 0x366fb24..33 and unconditional latest write at 0x366fb36..40 precede setting RDI to the current 12-byte input. The 0x366fb47 GOT call resolves to 0x162a290. The source consumer operates after that write, when entry.latest equals the current input.

The callee loads signed packed years (arithmetic shift 13) and 9-bit ordinals (shift 4). At 0x162a2a0..2ec and 0x162a302..343 it reduces signed years into Euclidean 400-year cycles, multiplies the within-cycle year by 365 and adds a byte from the table at 0x46bcaa. The verifier checks all 400 bytes by independently counting elapsed Gregorian leap years beginning with year zero. A computed within-cycle day of zero on either input takes a non-returning call at 0x162a425. The source exposes that edge as absence of a value. This is the actual native condition; it is not a comprehensive date validity check.

At 0x162a34b..38a, +4 is the unsigned seconds-of-day lane and +8 the unsigned fractional lane. If the left time-of-day is later and the right fraction is at least one billion, add one second; if earlier and the left fraction is at least one billion, subtract one second. Equal seconds leave this adjustment zero. The difference of the fractional words undergoes signed division with a Euclidean borrow. At 0x162a3f6..410 whole days are corrected by 146097 per cycle and scaled by 86400. The returned pair is floor seconds in RAX plus nonnegative nanoseconds in EDX. The result is finite over the packed lanes. 0x366fb4d..b9f clamps negative elapsed time to positive zero; the ordered strict comparison and configuration low bit gate the code-8 request on normal return. This is a logical elapsed-seconds calculation. No upstream time sampling source, clock trust, or threshold writer is inferred, and the recorder at 0x4524e40 remains credited to [#6056](https://github.com/lalalune/hyperliquid-source/pull/6056).

## Reproduce offline

From the repository root with the pinned ELF, Capstone 5.0.7, Python 3.12 and Rust 1.95:

```sh
python3.12 research/work-items/RE-001-node115-oracle-timestamp-difference/verify.py
python3.12 research/work-items/RE-001-node115-oracle-timestamp-difference/check_reference.py /path/to/chrono-0.4.45.crate
cargo test --locked --offline --manifest-path src/node115-oracle-entry-lifecycle/Cargo.toml
cargo test --locked --offline --release --manifest-path src/node115-oracle-entry-lifecycle/Cargo.toml
```

The independent oracle uses the public chrono 0.4.45 source archive with SHA-256 `1aa79e62e7697b8e29b513a68abacf485adcd1fe8284a4316c5ae868e6633327`. The runner also recognizes a previously cached Cargo archive. It compiles the original chrono library source in an isolated build against the repository's vendored num-traits, then calls its public calendar constructors and signed_duration_since. The comparison covers signed years, 400-year cycle boundaries, century exceptions, leap/fraction carries in both directions and dates near both representable limits. This is an independent behavior reference; no binary build-version attribution to chrono 0.4.45 is claimed. The source-owned tests traverse actual first/latest entry writes, observe strict equality, one nanosecond above threshold, even/odd flags, unordered threshold, reversed time and both native no-value edges.
