# RE-010 #3919 | How are global vote payloads 26 and 42 copied?

Exchange orchestration, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference dc0fc67d71 with the comparison functions from the
[scan packet](../RE-010-i3919-exchange-scan-map/README.md).
All addresses are ELF virtual addresses with exclusive ends.
Static analysis only. No gate changes.

## Evidence

In [the exchange global vote handler](../RE-010-node115-exchange-global-vote/README.md)
at 0x2bf00f0..0x2bf1e87, the switch at 0x2bf04da subtracts 20 from
the word at RSP+248. For 26 the signed entry at 0x60a570 (slot six
relative to 0x60a558) selects 0x2bf125d. It passes RSP+256 in RSI,
RSP+496 in RDI and calls 0x2ce4120 at 0x2bf126d. Three 16-byte
loads and stores put the result at RSP+8. The code writes 26 at RSP
and jumps to 0x2bf0515 for application. The scan of E8/E9 bytes in
.text finds this single direct call to the selected function. It does
not exclude indirect callers. census.json retains the bytes, entry,
bindings, both target FDEs and unplaced object metadata.

The data matches the shape of variant 26, g(MarginTable), in
src/action-wire/src/user/nested/global.rs and the description and
marginTiers fields in perp.rs. The probe models the owned counterpart
of that wire representation. The nominal names, UTF-8 guarantee and
signedness of the copied words are inferences. The binary distinguishes
a byte from a wider leverage field.

* At +17 a zero first length skips allocation and selects pointer 1.
  Otherwise the first length in bytes is both allocation size and memcpy
  count. At +67 or +155 a second length of zero selects pointer 8.
* A nonempty second field allocates length times 16. At +117 the
  loop copies a word and the byte at +8 in each element. The loop
  checks a byte offset against the allocation size and separately
  decrements a remaining item count. Padding is not copied as data.
* At +170 the second triple is stored before the first. Each output
  capacity equals the corresponding length. Allocation failure calls
  handle_error with alignment 1 or 8. The LSDA covers [+222,+236)
  with landing pad +238, which frees a nonempty first allocation and
  resumes the unwind. The first allocation error has no such cleanup.

## Implementation and comparison

The independent Rust in probe/ passes a borrowed tier slice across
the crate boundary. The destination uses two MaybeUninit fields so
the vector can initialize in place while the description remains
owned by the stack on failure. The caller reads both fields only
after normal return. The outer vote wrapper is a probe and is not
compared. The MIT allocator forwarder comes from the earlier L1Map
packet listed in MANIFEST.sha256. This is an isolated compiler probe.

Two clean builds agree on the STT_FUNC, operands and unwind inputs.
Three selected FDEs, 0 raw matches, 3 relocation-qualified, 0 unmatched.
For the table the equal-length FDE scan finds just one alternative. Both have the
same seven destinations. Only the exchange caller's copy is registered.

| Complete range | Raw | Outside fields | Placed | CIE / FDE / LSDA |
| --- | --- | --- | --- | --- |
| 0x2ce4120..0x2ce422c | 240/268 | 240/240 | 268/268 | 32 / 80 / 20 |
| 0x293a290..0x293a39c control | 240/268 | 240/240 | 268/268 | 32 / 80 / 20 |
| 0x2323710..0x2323810 rust-alloc | 248/256 | 248/248 | 256/256 | 24 / 60 / absent |
| 0x2699750..0x2699937 | 450/487 | 447/447 | 487/487 | 32 / 64 vs 60 / 40 |
| 0x244be40 control | 906/938 | 906/906 | 938/938 | 32 / 80 / 20 |
| 0x2447f90 control | 906/938 | 906/906 | 938/938 | 32 / 80 / 20 |
| 0x26a7b40 control | 163/171 | 163/163 | 171/171 | 24 / 56 / absent |

bodies.bin concatenates three unplaced symbols in registration order.
For the table, each four-byte field has
addend -4. The checker uses S+A-P and tests the entire placed body.
GOTPCREL at +36 and +94 binds to 0x64df480, +63 to memcpy at
0x64df508, +218 and +232 to 0x64df498, and +256 to 0x64df4a0.
PLT32 at +264 reaches 0x63f0a50 and its jump slot 0x64ee178 for
_Unwind_Resume. Relative addends, import symbols, the personality
pointer and complete placed exception records are checked separately.
The imported services and allocator implementations remain boundaries.

The comparator rejects each single low-bit byte flip, either extent
change, and a wrong name or addend for every operand. Rebuilding with
a 16-bit leverage field preserves the 268-byte extent and operand
positions but changes bytes +122, +133 and +134. A direct derived
clone in the exploratory build emitted 311 bytes. Using the slice
helper recovered the countdown. Returning a pair directly still
stored the description before the vector. These exploratory forms
are not registered.

## The second vector copy

The same signed dispatch table at slot 22 (0x60a5b0) selects
0x2bf1073 for tag 42. The call at 0x2bf1083 writes three words.
The branch copies them to RSP+8 and writes 42 to RSP. As for tag
26 it jumps to 0x2bf0515. The other E8 is 0x2936c3a inside
0x2936420..0x2937647, also reached by the global vote wrapper.
No other 256-byte FDE matches outside these two fields.

The wire candidate for x is Vec<u64>. The machine code copies
eight-byte elements, with no evidence for a nominal type or signedness.
The probe uses a Clone-only word to exercise the element loop.
Zero length selects pointer 8. Otherwise allocation is eight times
length. The unsigned comparison at +74 uses the minimum of length
minus one and the masked length. For valid nonzero vector lengths
one through four it takes the scalar path. From five it copies groups
of four with two unaligned 16-byte moves each way, then a scalar tail.
GOTPCREL +37 and +252 bind to allocation and handle_error with addend
-4. The code has no landing pad. Widening the other vote's leverage
field leaves this body and unwind records unchanged. Only the
dependency window is counted for this Vec operation.

## Downstream checks

Both branches reach 0x2bf0528 with the copied vote at RSI. The call
enters 0x28cd7a0..0x28d8ac4. Its second switch again subtracts 20
and uses signed displacements from 0x5fc024. Slot six selects
0x28cf6b6, which advances the input by eight and passes zero in
EDX to the [margin table validator](../RE-007-node115-margin-table-registration/README.md)
through 0x64e6b18 (RELATIVE to 0x469be20). Slot 22 selects 0x28cfc88,
advances the input by eight and calls 0x24a4560. That existing
action-wire guard accepts lengths through 10,000 and sets error
0x158 above that boundary. Both callers check for success word
0x1a2. On word-vector success 0x28cfcb8 computes the end pointer
using stride eight. This links both modeled layouts to their consumers
without claiming either callee or the full application switch.

## Selection before either clone

The earlier [cleared-group study](../RE-010-node115-exchange-cleared-group/README.md)
left the result of 0x2699750 opaque. Its two callers at 0x2420d97
and 0x2bf0323 lead to the same 487-byte wrapper. project.rs models
only the projection of an optional pair. Two independent builds in
the same two-unit probe substitute this source for exch/src/lib.rs.
The selector is a non-inlined opaque call boundary. The two endpoint
discriminants model the available range 0 through 133 and leave
134 for absence. They do not implement intermediate variants. The
iterator exports keep both tree cursors callable.

At 0x2699767 the wrapper calls 0x28b02b0. On tag 0x86 it writes that
word and returns. Otherwise it stages 304 bytes and drops two 32-byte
containers in order. On the deque paths, nonzero capacity scales by
32 for validator keys and 20 for user addresses. The high-bit sentinel
selects a tree. The wrapper drains its cursor until empty. It then
copies only the leading 240 bytes into the caller's result. If the
first cursor unwinds, landing pad +457 drops the second container,
then resumes. A panic in this cleanup reaches +481.

The four PLT32 fields at +24, +231, +407 and +469 bind the selector,
two cursor functions and cleanup. GOTPCREL +73/+437 bind memcpy,
+185/+365 bind sized free, +483 binds panic_in_cleanup. PLT32 +477
binds unwind resume. The same byte, extent, symbol and addend controls
apply. The checker follows the three cleanup symbols in this very
build and the second cursor from the cleanup. These are existing
windows and receive no new credit. The two PC32 Locations in each
cursor agree with navigate.rs at 600:48 and 198:39, including path
bytes and the file-pointer relocations.

The wrapper CIE and 40-byte LSDA match after placement. Its original
FDE is 60 bytes. The object FDE is 64, with a different length and
four additional trailing zeros after all common bytes agree. The
records are preserved in full. This is a code match with an unwind
gap. Among complete equal-length FDEs only 0x57c8f60 also agrees
outside fields. That preflight copy changes all four first-level
bindings above, so it gets no second window.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33 and rustc 1.95.0 (59807616e, LLVM 22.1.2). The checker runs
cargo +1.95.0 rustc -j 1 --quiet --release --offline --locked -p exch
--lib with --manifest-path pointing to probe/Cargo.toml, fresh target
directories and -- -Csave-temps. Opt level 3, two codegen units,
ThinLTO and overflow checks. RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all"
allows unresolved boundaries. No output is executed.

    p=research/work-items/RE-010-i3919-exchange-margin-clone
    python3 "$p/census.py" >work/margin-clone.log
    cmp "$p/offline.log" work/margin-clone.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    objdump -d -Mintel --start-address=0x2bf125d --stop-address=0x2bf12a6 artifacts/node/115/hl-node
    objdump -d -Mintel --start-address=0x2699750 --stop-address=0x2699937 artifacts/node/115/hl-node
    objdump -d -Mintel --start-address=0x2323710 --stop-address=0x2323810 artifacts/node/115/hl-node
    objdump -d -Mintel --start-address=0x2ce4120 --stop-address=0x2ce422c artifacts/node/115/hl-node

The vote handler, other payloads, full helper and data placement,
possible indirect calls and the component denominator remain open.
Next compare the table validator at 0x469be20 with the risk reconstruction.
