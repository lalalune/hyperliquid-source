# RE-009 #3923 · What does Order contribute to the ABCI observer length?

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference e1cf747173. All addresses are linked ELF VAs. Partial comparison
of a shared action-wire helper. No registration or gate change.

## Evidence

The [payload selector](../RE-009-node115-abci-action-payload/README.md)
passes action +8 at 0x36c5953 through 0x64e8f90. This resolves to the
1,021-byte FDE [0x37b97a0,0x37b9b9d). Offsets here are from that argument.
The observed branches refine the special-case path of the
[ABCI envelope](../RE-009-node115-abci-action-envelope/README.md).

* The first byte written at 0x37b97d4 is 1. The dwords at +80 and +84
  select the grouping. Tag 3 with an unsigned value above 100,000,000
  returns 182 at 0x37b98bd. Table 0x79c32c has four signed displacements
  to 0x37b982b, 0x37b981f, 0x37b9826 and 0x37b983f. Tags 0 to 2
  encode themselves as big-endian u32. Tag 3 adds three to its value and
  byte swaps it. The second overflow check against 0xfffffffc is redundant
  after the cap. Even on success it drops the unused error via 0x42320d0.
* The high-bit-only capacity niche at +24 selects byte 0 and no builder.
  Otherwise +40 is a count. At 0x37b98f2 the zero test XOR 3 produces 2
  for empty and 3 for nonempty. Both write 20 bytes from +56 followed by
  a big-endian u64 from +48. Above 255 the return at 0x37b997c is 317.
  Nonempty accepted lists add a one-byte count and traverse 32-byte rows
  from the pointer at +32, writing each row's +8 address and then its
  first qword in big-endian order. No row padding is emitted.
* The call at 0x37b9ac4 receives the vector and a state with null words
  at +0 and +32 and bounds at +64/+72 spanning 56 times the count at +16.
  The caller returns 418 and the resulting vector. Every observed success
  supplies a vector, so the absent fallback in the selector is unreachable
  from this helper on valid inputs.

I infer grouping, builder fee and share names from the order layout in
[src/action-dispatch](../../../src/action-dispatch/src/order_batch.rs).
Before the final row extension the lengths are 6 without a builder, 34
with an empty share list and 35 + 28 times the count otherwise. The last
case reaches 7,175 at 255. The downstream row format remains unresolved.

## Implementation and comparison

[Probe](probe.rs) and [offline log](offline.log). Two rustc 1.95.0 builds
agree. The complete function has 953/1,021 raw bytes equal and 946/957
equal outside sixteen four-byte PC32, PLT32 or GOTPCREL fields.
Of ten equal-length FDEs this is the only one within eleven differing
bytes. Zero raw matches, zero qualified matches, one unmatched target.
The four PC32 table entries resolve exactly. CFI and LSDA agree. The
personality symbol remains distinct from the target address.

The only residual spans three instructions at +0x1d7 through +0x1e5
exclusive. The node loads the output pointer, writes 317 and then loads
capacity. The probe loads capacity first. The same state follows under
the Rust assumption that the caller's output cannot overlap callee stack
storage. All eleven byte differences count. Limiting LLVM GVN's instruction
scan to two is a probe choice. The default build misses 71 bytes. Both
are retained in [bodies.bin](bodies.bin) with offsets, FDEs, hashes, operand
bindings and mismatch lists in [comparison.json](comparison.json).

## The extension call

The same build reconstructs the full FlatMap extension at 0x3d98140
(862/901 raw, 861/861 outside RELA) and its cleanup at 0x3d89bd0
(50/58 raw, 50/50 outside RELA). They are unique among 26 and 218
equal-size FDEs respectively. All twelve references are checked. Placement
reproduces both bodies and the unwind comparison differs only in the
extension personality. This accounts for the two null optional inner
iterators and the range of 56-byte inputs in Order. Both row calls select
0x3be5030. The first build forwarding an external vector generated an
887-byte extension with a call in place of the final tail jump. Having
the adapter own its vector and pass a mutable borrow to the external
encoder restores the tail jump. Other ways of obtaining an owned vector
could generate it too. The row encoder's internals remain open.

## Error handling in the same build

[join.py](join.py) replaces the minimal status with the MIT
[418-tag model](../RE-001-i3925-vaults-error-drop/README.md) and
compiles twice as a static library with its locked dependencies. The
Order symbol has identical unplaced bytes, including the eleven-byte
residual. The PLT32 field at +0xb2 now names the very destructor
rebuilt for 0x42320d0. Its entire 842-byte body matches outside RELA
(778/778), as do its nested drops at 0x4232440 (189/189) and
0x4233f10 (210/210). The earlier packet's raw compiler bodies are
reproduced. Its resolver checks all four tables, calls and exception
records. The test uses only the original layout stand-in and markers
for the opaque rows. No linked executable or captured binary runs.

The already registered RawVec helpers match outside RELA again.
Dependencies outside this lane are supporting evidence only. This does
not determine the other status payloads or close the component.

## Reproduce

Run from the repository root with the locked wrapped-action harness
dependencies cached. The script records the tools, builds offline with
three jobs and compiles the probe to objects. Only synthetic Rust tests
execute. They cover the priority limit and overflow, builder absence,
0/1/255/256 shares, error precedence and traversal order. Four altered
builds change the cap, endianness, error tag and grouping offset. All
are rejected. Each field and table entry has a destination mutation.

~~~sh
p=research/work-items/RE-009-node115-abci-order-framing
bash "$p/run.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
~~~

Pass `--write` to regenerate the raw bodies and JSON. Next isolate whether
sharing one drop block for the two early errors causes the capacity load
to move.
