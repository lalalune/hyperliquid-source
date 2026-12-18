# RE-001 #3929 — pretty JSON vote payloads from the 46b9320 dispatcher

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 01dcb2d409. Action-wire allocation, vendored-crates dependency.
Four empty-attribution s3 ledger FDEs. Static comparisons only. No gate change.

## Evidence

All addresses below are ELF VAs in hex. The caller has a single FDE
46b9320..46bae39. The census verifies the four transfers by decoding
from its first instruction. Each destination has its own .eh_frame FDE
with no LSDA. The end excludes padding.

| Start | Exclusive end | Transfer | Literal | Tag | Payload call |
|---|---|---|---|---|---|
|4596820|4596b97|46b937c call|7da362|qqq|466fe10|
|4596ba0|4596f17|46baa91 call|7da350|kkk|46aee10|
|4599e20|459a197|46b93f6 call|7da356|mmm|46aee10|
|459a5b0|459a902|46ba3c0 jmp|7d9f89|l|45f8db0|

The three calls pass two words from [RBX+8] and [RBX+16]. Each returns
to a branch to 46baa39, which clears EAX. The writers pass those two
words to the payload method in RDI and RSI, with the serializer in RDX.
The fourth arm passes a pointer to RBX+8. Its writer passes the serializer
first and the pointer second to 45f8db0, which tests the tree root
and reads the length at +16 when present.

The tag strings and shared callee agree with the vote variants in
src/node115-alt-trading-action-serialize/src/vote_global.rs. That source
supplies the Mode, OtherMode, Option<Window> and BTreeSet<u32> hypotheses.
46aee10 uses a four-way table at 7d6df4 and the letters e, t, m and n
at 7da048, 7d9f88, 7da15e and 7da15a. RE-010-alt-action-serializers
independently registered that Mode method. 466fe10 tests RDI for zero
and loads n at 466fe70 and m at 466ff08. These clues constrain the
payload types. No payload method gets comparison credit here.

All four writers use 46708b0 for escaped string content, 43bd910 for
reserve and 64df508 for memcpy. The two depth overflow slots resolve to
1681da0 and 1681e40. Locations 6493878 and 6493848 point to
z_vendor/serde_json/src/ser.rs lines 2022 and 2032, column 9.

## Implementation and comparison

add.rs specializes serde_json 1.0.154 serialize_newtype_variant for a
borrowed Vec, the four tags and the indicated argument layouts. Fixture
helpers assume infallible writes and panic on a serialization error.
This models the lack of an error test immediately after each payload
call. General error semantics are unknown. The script adds those
helpers to the temporary ser.rs module, requests inline(always) for
serialize_str, serialize_newtype_variant and format_escaped_str and
keeps format_escaped_str_contents out of line. These are comparison
conditions. The pinned vendor tree is unchanged.

With helpers in a separate module, all three 887-byte probes differed at
decimal offsets 277, 282, 287 and 289. The escaped string call passed
a formatter argument and put the length in ECX. The target uses EDX.
Compiling the helpers in the serializer module resolved all four bytes.

Two clean builds give four distinct symbols and two distinct raw byte
strings. The three equal unlinked bodies each have their own tag
relocation and the payload calls match the sharing above. No linked
operand is placed in the compiler output. Both tag and payload targets
are checked separately from the byte mask. The four FDEs cover 3,511
bytes, 3,231 raw-equal, 3,223/3,223 equal outside 72 four-byte PC32,
PLT32 and GOTPCREL fields with addend -4. Zero raw-equal functions.
census.json records each comparison, relocation, destination and hash.
bodies.bin retains the four compiler sections.

Flipping the first byte fails comparison. A changed tag displacement
survives masking but fails the destination check. The independent Rust
test covers empty and populated sets, duplicates, both option states,
each Mode selector and unsigned limits.

## Reproduce

Run from the checkout root with Python 3.12, pyelftools 0.33, Capstone
5.0.7, rustc 1.95.0 and LLVM 22.1.2. census.py runs locked offline Cargo
builds for x86_64-unknown-linux-gnu with 16 codegen units, ThinLTO,
overflow checks, opt-level 3, save-temps and path remapping. Only the
independent test executes.

```sh
D=research/work-items/RE-001-node115-pretty-vote-payloads
python3 "$D/census.py"
python3 "$D/register.py"
python3 tools/byte_window_overlaps.py
objdump -d -Mintel --start-address=0x4596820 --stop-address=0x4596b97 artifacts/node/115/hl-node
make verify catalogue-check
```

For initial generation use census.py --write, register.py --register
and make catalogue. Concrete source types, helper identity, vtable and
link placement, unwind programs and full component identity remain open.
Next compare the 466fe10 optional window helper against the same fields.
