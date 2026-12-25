# RE-006 orderbook-p03: stored order to frontend row, 0x58e9e20 (spot) and 0x58ea8d0 (perp) (partial, unequal extent)

Target: Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. ELF VAs, exclusive ends. MIT Rust. No gate change.

## Observations ([offline.log](offline.log), [observe.py](observe.py))

* Both functions are complete FDEs of 2,729 B (0x58e9e20..0x58ea8c9, 0x58ea8d0..0x58eb379). With rip displacements and
  branch targets replaced, all 524 instructions are equal between them; only the direct callees differ.
  0x58e9e20 calls the spot slab row builder 0x58eb380, the spot trigger row builder 0x58ecac0 and the row collector
  0x5b304d0; 0x58ea8d0 calls the perp builders 0x58eb9d0 and 0x58ed0f0 and the collector 0x5b30830. Both call the
  same drops 0x5957f70 (two-buffer drop), 0x5b1e430 and 0x5953470 (168-byte row drops) and 0x63f0a50 (_Unwind_Resume).
* Direct callers of 0x58e9e20: 0x58639ca, 0x58fb61e, 0x58fc1db, 0x58fef1e, 0x58ffadb, 0x5938c8e, 0x5938f0e; of
  0x58ea8d0: 0x586658a, 0x58fd232, 0x58fde51, 0x5900b32, 0x5901751.
* Arguments: rdi output row (168 bytes, copied out with one memcpy of 0xa8), rsi the book passed through to the
  builders, rdx an owned entry read at +0x00..+0xc8. The byte at entry +0x19 selects the path: value 2 builds a
  0x110-byte record on the stack and calls the slab builder (rdx record, rcx entry +0x98); any other value builds a
  0xc8-byte record and calls the trigger builder (rcx a copy of the 20 bytes at entry +0xb4, r8 entry +0xa0, r9
  entry +0x98).
* The 12 bytes at entry +0xa8 are converted with the chrono NaiveDateTime day/second arithmetic (multipliers
  0x15180 and 0x3e8) and clamped at zero, in both paths.
* The optional block at entry +0x60 (niche 0x8000000000000000 in its first word) is cloned into each record: a
  32-byte-element buffer is allocated with length = capacity, plus the word at +0x78 and 20 bytes at +0x80. The
  clone is freed after the builder returns, the original at the end.
* The slab record carries the entry word pair +0x00/+0x08 twice: as given, and as value-or-zero in two size slots;
  its kind word is 1 when entry byte +0x10 is 3, else 0. The trigger record computes its kind as
  (2 * byte +0x19 + 3) xor byte +0x18 and copies the 16 bytes at entry +0x10.
* After the row is built, the 0x48-byte element buffer at entry +0x48 is consumed by the collector together with
  six captured words (book, user copy, entry +0x98, and pointers to the id, the time and the optional block); the
  result replaces the row vector at +0x30, whose old elements are dropped with 0x5b1e430.
* Cleanup drops the record through 0x5957f70 (at record +0x20 for the slab path, record +0 for the trigger path),
  the row through 0x5953470, and frees the two entry buffers.

## Comparison

[harness/](harness/) is a cargo workspace (rustc 1.95.0, release, opt-level 3, overflow checks, ThinLTO, four codegen
units for the l1 crate, tikv-jemallocator 0.6.0 in the bin crate, chrono 0.4.38). One generic `convert<V: Venue>`
gives both instances; the builders, the child conversion and the collector are never-inlined stand-ins with the
observed ABI. `record.py` builds it, reads both STT_FUNC bodies and compares them with the FDE bodies:

| target | target | built | instructions | equal, operands exact | registers masked | registers and stack masked |
|---|---|---|---|---|---|---|
| 0x58e9e20 spot | 2,729 B, frame 0x3f8 | 2,745 B, frame 0x3a8 | 524 / 536 | 215 | 366 | 446 |
| 0x58ea8d0 perp | 2,729 B, frame 0x3f8 | 2,745 B, frame 0x3a8 | 524 / 536 | 215 | 366 | 446 |

Two fresh builds give the same bodies (SHA-256 ed2508da... and 870c363d..., offline.log). The windows are registered
as extent-mismatch with the words "unmatched same-extent candidate" in their labels.

Remaining differences: stack-slot roles and register allocation; the clone free after each builder is one shared
tail in #115 and two in the build; #115 tests the optional block capacity with `test; jle` where the build
uses `lea [x*2]; test; je` (after the builder) and `cmp 0x8000000000000000; je; test; je` (at the end); the frame is
0x50 bytes smaller in the build.

## Negative results (offline.log, `record.py --variants`)

codegen-units 1 (2,395 B, 245/348): the record drop is inlined; codegen-units 2 (2,539 B, 255/368); ThinLTO off
(2,727 B, 343/425); fat LTO (2,689 B, 220/323); a pub generic `convert` (2,745 B, 365/445, the collector is called
through the GOT). The packet keeps four units and a crate-private `convert`.

## Build devices (not claims about #115)

The collector is a never-inlined generic `collect_rows` so that the call stays out of line as at 0x58ea6be; the
three `drop_terms_*` functions give the record drop extra users. Field and type names are projections chosen for the
layout; the original names are unknown.

## Inference and unknowns

Inference: this converts a stored resting or trigger order with its child orders into the frontend open-order row
(the builders it calls are the registered spot and perp row builders), recursing through the collector for the
children; the perp twin is the same generic source instantiated for the perp book. Unknown: the real types and names,
whether entry +0x28 is used, the closure body called by the collector, and the source of the drop and stack-layout
differences listed above.

## Reproduce

    python3 research/work-items/RE-006-node115-orderbook-p03-order-row-58e9e20/observe.py
    python3 research/work-items/RE-006-node115-orderbook-p03-order-row-58e9e20/record.py --out "$TMPDIR/rr"
    python3 research/work-items/RE-006-node115-orderbook-p03-order-row-58e9e20/record.py --out "$TMPDIR/rr" --variants
    python3 tools/run_tests.py --only tests/test_orderbook_p03_order_row_58e9e20_115.py
