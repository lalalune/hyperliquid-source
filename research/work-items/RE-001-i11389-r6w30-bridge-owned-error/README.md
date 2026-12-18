# RE-001 #11389 #3929: complete bridge rejection owned-error constructor

Component allocation: bridge; shared dependency helper, not exclusive bridge code.
Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Predecessor worker commit: `684da4876e2589853362e76083508ae5b9a84597`.
No old packet was restored or modified. No new gate or coverage registration.

## Bounded increment

The previous worker packet left the allocating constructor called by bridge
reader `visit_u8` helpers unresolved. This packet independently compiles the
complete constructor at ELF VAs `0x18be120`, `0x3046740`, and `0x4892290`.
Each full FDE is 154 bytes. The predecessor's direct callers are respectively
`0x264a960`, `0x3809440`, and `0x5891f90`, with call instructions at offset 100.
Ownership is this established bridge call path; these helpers have many other
callers and do not establish the private generic reader types.

Earlier `RE-015-chain-codec-115/tagged-owned-error` documented the even-pointer
path and output tag; `RE-010-node115-variant-generic-errors` documented related
callers. Those observations are context, not newly counted work. The increment
here is a fresh full-body Rust comparison including the odd-word literal arm,
empty literal, allocation failure edge, and boundary tests for the owned result.

## Observations and independent implementation

`constructors.asm` records complete bounded disassembly. The second argument
word's low bit selects two paths. When clear, the body calls the formatter
through GOT `0x64df6e8`. When set, shifting right obtains a byte length. Zero
uses pointer value 1 with length/capacity zero; nonzero calls `0x64df480`,
checks for null, and copies through `0x64df508`. Null branches to the final
nonreturning call through `0x64df498`, with alignment 1 and the requested size.
Normal return copies three words into output offsets 8, 16, 24 and stores tag 6.
No output padding is read or written by this observed function.

`constructor.rs` is independently authored MIT Rust using `fmt::format` and
explicit field initialization of a layout surrogate. It does not claim the
original private enum declaration. Explicit writes avoid copying unspecified
padding. The compiler generates the complete target instruction sequence,
including both formatting representations and the failure branch. There is
no transplanted executable code or inline assembly.

## Reproduce and expectations

From repository root, with Python 3 + pyelftools and installed Linux x86-64
rustc 1.95.0:

```
python3 -B research/work-items/RE-001-i11389-r6w30-bridge-owned-error/replay.py
```

No required arguments; paths resolve from the script, including alternate cwd.
The replay checks the entire target digest before claiming any comparison,
parses actual FDEs, compiles twice with edition 2021, opt-level 3, one codegen
unit and ThinLTO, and compares complete symbol/FDE extents. Temporary outputs
are confined to this packet and removed. No target execution or networking.
Only independently authored Rust unit tests execute.

The only normalized operands are four 4-byte RIP-relative indirect-call
slot displacements at offsets 31, 50, 73, 150. All 138 remaining bytes must
match. Each target slot is checked against the four addresses above and its
actual ELF relocation is retained. Source relocation records are retained too.
This normalizes call-site placement, **not callee equivalence**: allocator,
formatter, memcpy and allocation-failure helper bodies remain outside the
comparison. `replay.log` retains complete source/target bytes and raw equality
counts; no bytes are trimmed, padded or hidden on extent mismatch.

The replay rejects every single-byte corruption outside these operands in
each target body, each changed target displacement, both truncated and extended
bodies, and interior FDE starts. Rust tests exercise empty and Unicode/NUL
literals, owned dynamic strings after dropping their input, lengths
0/1/7/8/15/16/255/256/65536, and signed/unsigned integer extremes. They verify
32-byte surrogate size, payload offset 8, tag 6 and exact text. These are source
contract tests; they do not execute target instructions or force allocator OOM.

## Limits and next question

This is a normalized complete-function match with explicit unresolved callee
closure. The private error enum, allocator identity, allocation failure runtime,
unwinding behavior and bridge reachability of the literal arm are not recovered.
The prior bridge helper passes aligned dynamic arguments, so the literal arm
is a property of the shared constructor, not demonstrated bridge input behavior.
No full bridge/reader/node equivalence or milestone change is claimed.
Next: establish the target formatting helper's full contract and its relation
to the source standard-library call, preserving allocator and unwind differences.

## Recorded validation

- `make doctor`: passed; exact whole-node rebuild remains unavailable.
- `make verify`: passed on this refreshed snapshot, including 10,599 manifests.
- `python3 -B -m unittest -v tests/test_alt_state_decoders_115.py`: 67 tests passed (`focused-tests.log`).
- Both root and packet-cwd replay: two reproducible builds, two Rust tests,
  435 corruption controls; full call operands and output bytes retained.
- `make reproduce`, packet manifest and staged `git diff --check`: checked before
  commit; logs retained where applicable.

Raw-equal byte counts in target order: 138/154, 138/154, 138/154. All three are normalized-only full-function matches.
