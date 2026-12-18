# RE-004 #3908 · Spot amount conversion at 0x22e5090

Assets, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference def114e978. Static only. Can a single Rust function reproduce
the amount and bounds error copies, the balance lookup on rejection and
the successful output? The [previous handoff](../RE-004-node115-spot-amount-caller/)
traces a selected path to the accepted quotient.

## Observed

FDE 0xcfa2dc covers [0x22e5090,0x22e537d), file offset 0x22e4090.
Scanning .text for E8 rel32 to this entry and decoding from the enclosing
FDE finds 0x2d36a84 in [0x2d36860,0x2d3764c). The
[consumer packet](../RE-004-node115-spot-amount-batch-handoff/)
traces the records downstream. Offsets below are bytes.

- At 0x22e50f2 the call to 0x29aea00 receives source+64, source+56
  and state+16. The result tag at stack+16 must be 0x1a2. A different
  tag takes the copy at 0x22e517d, including the six bytes after the tag
  and the qword at +8. It skips the later checks.
- A nonzero byte at source+81 invokes 0x4716cc0 on state+0x370 at
  0x22e511b. The lazy default is checked even on a hit. The index at
  source+56 selects a 32-byte pair with diagnostic l1/src/spot_meta.rs
  590:25. The first 16 bytes and selected account feed 0x46de680 at
  0x22e516e. The caller then writes 0xd3 unconditionally. Both token
  balance reads precede the refusal.
- Otherwise 0x22e51d6 inverts the byte at +80. When the leading word
  is 0x8000000000000001, the caller skips 0x292a0c0 and uses tag two
  and zero for the optional bound and value. Otherwise 0x22e5219 calls
  that helper with the source, pair, inverted flag, reference and
  metadata. The error path at 0x22e52a6 has different copy boundaries
  from the amount error. Both preserve the returned tag.
- The unsigned word at +72 converts to f64 and multiplies by 60.0 at
  0x22e525d. All u64 inputs give finite products. The comparison at
  0x22e5265 still checks against positive infinity. Output stores the
  optional bound at +8/+16, pair at +24, quotient at +32, scaled value
  at +40, helper value at +48, then zero, source+82 and the inverted
  flag at +56..+58. The tag 0x1a2 is published at 0x22e529f.

## Reconstruction and controls

[amount.rs](amount.rs) uses the MIT [balance model](../RE-010-node115-system-full-balance-identity/)
and the [IndexMap 2.7.1 and default layout](../RE-004-node115-spot-lot-remainder/).
Bounds, minutes and randomization are inferred names. The sparse error
enum models size, alignment and the known result tags. The hook contracts
only admit the declared variants. The compiled probe never receives
target objects. The tests use synthetic hooks for division and bounds.
Their implementations do not establish those helper semantics.

Using array map directly yielded 752 bytes. The input pair occupied
stack+0x80 and the output reused the first result slot. Limiting the
pair's lifetime to a block that returns the two balances switched these
slots. Inverting the flag at input capture and using is_finite reproduced
the instruction order and floating comparison. A build without the
inversion is rejected at 751 bytes.

Two offline builds agree on the entire 749-byte STT_FUNC and 166
instructions. [bodies.bin](bodies.bin) preserves the unplaced object
bytes. 684 bytes equal the target directly. All differences are covered
by 17 four-byte ELF RELA fields, including three bytes already equal.
[census.json](census.json) records all PLT32, PC32 and GOTPCREL sites,
their targets and addends. The two references to the Once flag have
addend 76 for base+80. All others use -4. No other text is normalized.
The CIE and FDE range and CFI agree after excluding the record pointers
and any trailing zero alignment. No LSDA. Constant bytes, default, vtable,
Locations and pointer roles are checked separately. The bounds diagnostic
retains the probe's source location. Each of 749 single-bit edits and
17 one-byte destination shifts fails comparison.

The same build matches 0x4716cc0 (191/205 raw), 0x45584b0 (289/289),
0x3d25c00 (50/50), 0x3ced300 and 0x3c4c590 (90/102 each) after field
placement. These are cross-checks with no extra window or unwind credit.
The lookup adapter is a five-byte jump to a 472-byte array mapping
versus 496 at 0x46de680. Both raw bodies are retained. Both model
deque calls lead to the checked 289-byte search. The two six-byte
divisor and margin adapters call external contracts. Their bodies,
the array mapping, hash, find, panic and Once internals, runtime behavior
and full assets identity remain open. No gate change.

## Replay

Linux x86-64, Rust 1.95.0, ThinLTO, optimization level 3, overflow
checks, eight codegen units and inline hint threshold 325. Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33. Only synthetic tests run. Neither
the captured node nor any compiled shared library is loaded.

```sh
p=research/work-items/RE-004-node115-spot-amount-linked
bash "$p/replay.sh" >work/amount.log
cmp "$p/offline.log" work/amount.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
elf=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x22e5090 --stop-address=0x22e537d "$elf"
objdump -d -Mintel --start-address=0x46de680 --stop-address=0x46de870 "$elf"
objdump -d -Mintel --start-address=0x2d36860 --stop-address=0x2d36a93 "$elf"
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

[offline.log](offline.log) includes the four controls for the direct
path, scaled boundary, optional bounds, both forwarded errors, missing
and present user and invalid pair. Next resolve the B-tree and array
code generation in the two-token lookup.
