# RE-001 #3906 foundation 16 | owned thread names

Linux AMD64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 62418c8485ffdd7c8a6c9a5378e2dde96647c981. New Rust and checks MIT.

## Question and scope

Which capacity paths excluded by RE-012-owned-cstring-115 matter to a
second caller of the same finalizer? The existing no_std lib.rs takes a
slice, allocates len+1 and copies. Its std probe.rs counts allocation
requests and checks against std CString. tests/node115.rs and
tests/target_vectors.rs exercise the slice API. Cargo.lock has no external
packages. The new src/thread_name.rs consumes String using alloc and the
existing Error. tests/thread_name.rs builds it by path and observes the
System allocator. This is a standalone module, outside the public library
exports because tests/test_node115_varint_cstring_emulation.py requires
byte equality of lib.rs with another component.

## Observations

offline.log records four whole FDE partitions from the ELF, local jump
targets checked at instruction boundaries and selected disassembly. No
rebasing or masks. Both 141ea80 and 5ca584e call through RELATIVE slot
64df690. The latter caller forwards the original three words unchanged
on clean input. A zero diverts to 5ca585e (via 5ca585b for refinement).
For valid capacity negation cannot overflow. The four stored words include
the offset at rbp-10h. The call at 5ca589b uses the 47-byte thread-name
diagnostic and is followed by ud2.

At 141e189 equality diverts before the terminator store. The helper at
141e0e0 receives len+1, with old length equal to capacity. It selects
64df480 for empty storage or 64df588 for nonzero old size. On success
141e1ff writes zero at the old end. With spare room 141e18f writes zero
first. The unsigned comparison at 141e199 skips resizing for exact fit
and otherwise 141e1a9 requests the incremented length via 64df588.

## Interpretation and limits

The word order is inferred as capacity, pointer, length from these uses.
The thread-name String interpretation agrees with the diagnostic and
RE-002-node115-thinlto-constant-references. Allocator names follow
RE-002-node115-jemalloc-source-link at 6355830 and 635a7a0. This models
valid Strings, including empty, full, one spare and excess capacity.
No claim about observed runtime frequencies. The Rust boundary returns
the owned error before native panic and maps failed growth to Allocation.
Fatal shrink failure, unwind, allocator implementation, original ABI and
OS thread creation are excluded. No captured execution. No new registered
window or gate. Existing caller comparison remains 352/355 and the other
three ranges already have full registered comparisons.

## Evidence

Change types: non-ui

Test results: From checkout root, run the commands below. Rust 1.95.0
debug and release each pass four tests including 1,717 calls in the
new test (44 capacity cases, 1,660 double-NUL cases, 11 growth refusals,
two UTF-8 cases). Full suite delegated to integration.

Proof of change: The caller can reuse one spare byte without allocating,
grow exactly once or shrink once. Errors retain pointer, capacity and all
bytes. A compiled try_reserve mutant grows then shrinks on empty input.
The in-memory jbe to jb mutation fails the exact-fit check independently
of the target hash.

Runtime logs: offline.log contains the static checks and Rust test output
including both rejected controls. verify.py uses Python, pyelftools,
Capstone and cargo +1.95.0 test --offline --locked -j2 with a temporary
target directory under work/ and repeats with --release. Tests use --test-threads=1 for stable log order.

```sh
make doctor
make verify
p=research/work-items/RE-001-node115-part-foundation-16-proof
python3 "$p/verify.py" > work/foundation16-replay.log
cmp "$p/offline.log" work/foundation16-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
