# RE-010 · Exchange stake array growth and cleanup

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

What accounts for the six-byte shortfall in the
[previous ABI experiment](../RE-010-node115-exchange-stake-collector/README.md)?
When does the collector release a partial array? This packet adds the
unlinked [collector](collector.rs), [verifier](verify.py), three exchange
entries in `research/byte-windows.json` and the two corresponding census
test totals. The earlier 536-byte result is preserved.

## Observations

| Collector, exclusive end | Incoming direct call sites | Cursor | Reserve | Growth |
| --- | --- | --- | --- | --- |
| 0x235a050..0x235a26e | 0x2bebe8f, 0x2c596ff, 0x2c69863 | 0x294ceb0 | 0x231e050 | 0x231dc90 |
| 0x5b7a610..0x5b7a82e | 0x54c39cf, 0x55cf7d5, 0x55f5393 | 0x543ffc0 | 0x5963a10 | 0x5963650 |
| 0x5b9c890..0x5b9caae | 0x54c53ef, 0x55cfc35, 0x55f576e | 0x543ef80 | 0x5963a10 | 0x5963650 |

The [cursor](../RE-010-node115-exchange-cursor/) can return 0 (product
error), 1 (word in RDX) or 2 (exhaustion). Both calls test AL bit zero.
The probe keeps the byte return type and masks it before interpreting it
as a Boolean. The empty path starts at +0x175, the array copy at +0x18e
and the shared epilogue at +0x1a5. The growth branch compares the current
length in R14 to capacity at stack +0x10. It calls reserve with the
storage pointer, length, one extra element and layout arguments 8 and 8.
For a full buffer of four or more words the observed branch doubles the
capacity, requests eight bytes per word via 0x64df588, stores the new
pointer and capacity and reloads the pointer before appending the word.

The three FDEs point to exception data at 0x21249c, 0x3f8348 and 0x3fa4cc.
All four call-site rows have action zero.

| Relative interval | Landing pad | Calls in the interval |
| --- | --- | --- |
| [0, 0xe0) | none | initial cursor, allocation |
| [0xe0, 0x11d) | +0x1f5 | reserve, later cursor |
| [0x166, 0x1c4) | +0x1f0 | overflow checks on a full buffer |
| [0x1c4, 0x21e) | none | allocation failure, initial hint checks, release and resume |

At +0x1f5 the code saves RAX in RBX and reloads capacity. Zero capacity
skips release. At +0x1f0 the code saves RAX and jumps directly to +0x202.
Here R14 still holds the positive length equal to capacity. A scoped
borrow conveys this fact to the compiler for the hint calculation alone.
The common path reads the pointer at stack +0x18 and passes it, capacity
times eight and zero through 0x64df4a0. Both paths pass the saved exception
to the imported `_Unwind_Resume` at 0x63f0a50.

## Evidence

Change type — non-UI. Offline replay from the repository root with Python
3.14, rustc 1.95.0 and local dependencies for the earlier comparisons.

```sh
python3 -B research/work-items/RE-010-node115-exchange-stake-cleanup/verify.py
python3 -B research/work-items/RE-010-node115-exchange-stake-collector/verify.py
python3 -B research/work-items/RE-010-node115-exchange-cursor/verify.py
(cd research/work-items/RE-010-node115-exchange-stake-cleanup && sha256sum -c MANIFEST.sha256)
```

Proof of change — two independent builds emitted one identical
[542-byte Rust function](rebuilt.hex) used for all three comparisons.
[Bindings](bindings.json) include all native bytes, 135 instructions per
collector, raw differences, individual operand destinations and the two
sets of diagnostic locations. Raw agreement is 484, 494 and 494 bytes.
All 482 bytes per function outside fifteen four-byte PC32, PLT32 and
GOTPCREL fields agree. The 63-byte call frame instruction streams and
26-byte exception tables also agree. Neither is counted in the 1,626
code bytes. The probe recreates the instruction layout with local Rust
contracts for cursor and reserve. It remains outside the exchange build.

Test results — [replay](replay.json) records 68 cases per collector.
The interpreter follows the original reserve and growth code on the
word-array paths. It checks the preserved prefix, live pointer, capacity,
release arguments, diagnostic locations, allocation failure layout and
exception argument. Each collector rejects 16 changed instruction bytes,
15 changed destinations and six exception table changes. Five further
instruction mutations per collector change the release or resume behavior.
[Offline logs](validation.txt) include reruns with the original cursor
instructions and the Rust exchange comparator.

The gate normally supplies only four categories. Longer streams,
overlarge cursor indices and cleared capacity during reserve are synthetic
controls. The subtraction failure has a table entry, but no input here
makes that branch reachable. An injected failure models transfer from
a protected call to its landing pad. Allocator internals, stream provider
identity, concrete unwinder behavior, panic internals, link placement and
full exchange identity remain open. No change to the milestone gates.
