# Locating the 516/294 difference in the deque destructor

RE-001 #3906, foundation. Linux x86-64 node #115, ELF virtual addresses.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

At e558ef9e57044b574eaedf34351c5647cdc0fb97 the [open comparison](README.md)
at 0x585ff10 asks which inner drop is inlined. The 516-byte build performs
the two component map cleanups in the deque loops. A second build of the
same layout puts **the value alone, at row offset 32**, behind the call
boundary. Calling the drop for the entire 96-byte tuple gives a distinct
262-byte result. This distinction also holds for the guard that cleans
up the second slice if dropping the first slice unwinds.

## Controlled builds

[inner.rs](inner.rs) places the layout from [rows.rs](rows.rs) in its
own crate. All four builds use the same type definitions and the same
[allocator imports](driver.rs). Only the codegen unit count and exported
uses in [ring.rs](ring.rs) differ. These uses affect which bodies LLVM
can inline. These controls leave the original build flags unknown.

| Build | CGUs | Extra uses | Standalone deque Drop | Observation |
| --- | ---: | --- | ---: | --- |
| A | 16 | none | 516 | Full unrelocated SHA-256 equals the source hash in [census.json](census.json) |
| B | 16 | collect the inner map and consume a deque | 262 | Four references to tuple glue |
| C | 2 | as B | 294 | Four calls to value glue plus two from the 116-byte guard |
| D | 2 | as C plus a pointer to the empty-key tree destructor | absent | The value glue itself matches the 255-byte target |

In A, the two allocator references at +0x79 and +0x142 occur alongside
two calls to the 32-byte key tree destructor (+0x97, +0x124) and four
empty-key tree drops. Two tuple cleanup references survive at +0x1ad
and +0x1da. The [log](inlining.log) records displacement field offsets
for A and actual instruction addresses for C and D.

In C, the normal calls at 0x585ff8d and 0x585ffbd and the cleanup calls
at 0x585ffec and 0x586000d agree on 0x57d9c10. The call at 0x586001d
reaches 0x57e11b0, whose two value calls agree on that same destination.
All six compiled references bind the same defined symbol. The caller and
guard match 258/258 and 100/100 bytes outside their relocation fields.
C's inner body is only 213 bytes. D independently reproduces 231/231
non-field bytes there, including the tail jump at 0x57d9cdb and unwind
call at 0x57d9cfc to 0x524d700. **No single build here matches all three.**

## Validation and limits

[inlining.py](inlining.py) compares linked FDE extents with ET_REL
symbols, checks every relocation's opcode, zero field, kind, addend,
symbol role and direct destination or relative slot, then compares all
remaining bytes. It checks CFA, CIE, personality, LSDA and call sites.
External destinations are checked against fixed node addresses. Their
semantic labels come from the compiled imports and prior comparisons.
The [sysroot study](../RE-002-node115-sysroot-residual-census/README.md)
already supplied a layout-equivalent deque, the [state readers](../RE-001-node115-state-json-readers/README.md)
a value layout, and deps-wave-3929.json a guard copy. The contribution
is the controlled distinction between tuple and value glue for this
packet's layout. Original names, exact compiler decisions and whole-image
identity remain unresolved. No new bytes are registered.

From the repository root with the pinned node in artifacts/node/115,
Python 3.14.5 and rustc 1.95.0 with x86_64-unknown-linux-gnu installed,
the following produced identical output twice on macOS arm64. The
linker stand-in /usr/bin/true leaves saved ThinLTO objects for inspection.
Neither the node nor the compiled probes execute. The synthetic test
changes each guard byte and challenges symbol identity, relocation
kind, addend, slot resolution and missing fields.

```sh
p=research/work-items/RE-001-node115-l1map-address-nonce
python3 -B "$p/inlining.py" | diff -u "$p/inlining.log" -
python3 -B -m unittest discover -s tests -p 'test_vote_inlining_115.py'
```

Next test whether retaining a separate inner tree iterator can preserve
the value body and both deque bodies in one build.
