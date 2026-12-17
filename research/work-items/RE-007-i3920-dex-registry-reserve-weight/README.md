# RE-007 #3920 · Reserve-weight charging through clearinghouse zero

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `51380396669285a5593aaed6525116922d3c9dec`. Independent MIT Rust probe.
Static ELF virtual addresses. No captured program executed.

## Evidence

Change types: non-ui

Proof of change: The timed arm 66 wrappers in
[RE-010](../RE-010-node115-reserve-weight-handlers/README.md) previously stopped
at these two previously unregistered RE-007 closure FDEs. The caller passes
the amount and a pointer to the tail at payload +8. The verifier decodes both
call displacements and checks the caller and callee extents in .eh_frame.

| Call | FDE, exclusive end | Houses | Context | Account lookup |
|---|---|---|---|---|
| 0x58c23ca | 0x55f5af0..0x55f5cb5 | +0x1330 | +0x1348 | +0x14d8 |
| 0x58c232a | 0x55f5cc0..0x55f5e85 | +0x7c0 | +0x7d8 | +0x968 |

Observations relative to each start, from GNU objdump -d -Mintel with those
start/stop addresses. The empty Vec path at +0x17c unwraps error 0x156
at clearinghouses.rs line 17 column 33. At +0x48 a nonzero tail byte
selects the following 20 bytes in place of the input key for lookup. A
null result returns 0x36 before the multiplication. At +0x9d unsigned
multiplication by 500 can overflow (tag 0x154 alone). Otherwise a product
at least 922337203685477580 returns 0x154 with the product at +8.
The call at +0xe3 uses the original key copy. A return below cost
drops temporary 0x34 and returns 0x35. On success the calls at +0x121 and
+0x139 take the cost. The word at lookup result +0x28 increases by the
original amount with saturation, followed by tag 0x1a2.

## Comparison

Test results: [offline.log](offline.log) captures the commands and 53
passing Rust tests including two boundary tests. From the packet directory
run `python3 verify.py` and `cargo +1.95.0 test --offline --locked`.
Python 3 with pyelftools 0.33, Rust 1.95.0, Cargo release opt-level 3,
16 codegen units, overflow checks on. The source panic location is
deliberately aligned. Both fresh builds must agree on each complete
STT_FUNC and RELA list. The one-call saturating_add probe produced 449
bytes, missing the second conditional move at +0x153. Explicit
overflowing_add with a saturating fallback reproduced both moves.

Runtime logs: [offline.log](offline.log), [records.json](records.json) and
[bodies.bin](bodies.bin) preserve the raw object comparison. Two qualified,
zero raw-equal, zero unmatched of two. 808/906 raw bytes equal. Each FDE
has 15 four-byte PC32, PLT32 or GOTPCREL fields with addend -4. All
786 non-field bytes match. No linked operands written to source bodies.
Each target field must resolve to its pinned address, including distinct
drop FDEs, the five GOT slots and their FDEs, the unwind jump slot,
the equal unwrap literal, the equal Location and the 112/16 Debug vtable
shape with drop and fmt FDEs. Single-bit changes in every byte and
crossed layouts fail. Registry overlap counts went from zero to one
per interval including this packet.

## Inferences and limits

The type names, mutable references, overflow payload projection and separate
drop types are rebuild choices. The lookup and support functions model
argument passing for the caller and test fixtures. Their bodies, including
the balance interpretation, original account container, error formatting,
unwind metadata and whole-component ownership remain unproven. No helper
bytes credited. The upper closure slice had 180 of 245 starts absent at
base and 178 after registration. This counts any registered start across
components and says nothing about full identity. Next check the independent
PDI sweep helper bindings. No gate change.
