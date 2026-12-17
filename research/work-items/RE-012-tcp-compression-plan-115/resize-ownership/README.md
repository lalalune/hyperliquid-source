# RE-012 #3911 TCP compression buffer selection

Transport, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 5a94ec4b809be9e4cffe3cd2087e2ed145437d50. Independent Rust in
src/node115-tcp-compression-plan/src/lib.rs and tests/resize.rs.

## Reproduce from repository root

Run with Rust 1.95.0 on PATH, Python and binutils as in tests.log,
Capstone as in static.log. Only locally compiled Rust executes.

```sh
d=research/work-items/RE-012-tcp-compression-plan-115/resize-ownership
python3 "$d/replay.py"
bash "$d/check.sh"
make verify catalogue-check
```

## Observations and interpretation

static.log uses ELF VAs, .text file delta -4096, readelf FDEs and
R_X86_64_RELATIVE destinations. In the listener writer 0x2b7a290,
the prefixed count in r12 above the allocation clamps and jumps to
0x2b7a5cf. Equality reaches the same original pointer via jae. Only
strictly smaller counts call 0x635a7a0 with the original pointer
and selected size. A zero result at 0x2b7a5c2 branches to 0x2b7a9cc,
passing (1, selected) to 0x141e264, whose nonzero first argument
dispatches to 0x141e251. The caller continuation ends at ud2.
Interpretation is shrink and allocation failure. No normal report
or fallback to the original pointer on that edge.

Success updates the stored capacity and uses the returned pointer.
After reporting, +0x68/70/78 receive capacity, chosen pointer and size.
On upper-word rejection a positive capacity routes this pointer to
0x635de30. This supports the Rust owner transfer and drop order.
The callback owns cleanup on failure. Rust errors model terminal
edges without asserting native unwind or allocator internals.

## Results

before.log captures compiler errors with the new test on base.
tests.log records six passing tests per profile, 81,951 legacy frame
cases each at O0/O3, eight detected legacy mutations and two expected
test failures under reporting-order and equality mutations. The new
tests cover zero, below/equal/above capacity, preemption by tag and
overflow, and simulated 4 GiB rejection with and without resize success.
Three altered machine operands rejected. Refreshed parent live hash
after replay. Whole-crate cargo fmt --check also flags an upstream test
import order (upstream-fmt.log). Changed files pass rustfmt.
No native execution, binary match, normalization, gate or registration.
Next check actual net-utils codec allocation retention.
