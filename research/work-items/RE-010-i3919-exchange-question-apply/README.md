# RE-010 #3919 | What is applied before the registration event?

Exchange caller evidence for the shared outcome tracker. Linux x86-64
node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source baseline 8b70242328479d0e34542a870139a0927973baf0. MIT Rust
probe. One complete relocation-qualified application function. No gate
request or first-party registration here. The adjoining question update
and clone belong to the [risk reconstruction](../RE-007-node115-risk-question-add/README.md).
Ownership of this shared callee remains open.

## Evidence

All locations are ELF VAs, ends exclusive. Scanning .text for FF 15
and FF 25 references to 0x64e7e00 gives calls at 0x2c5d28b, 0x55d6c38
and 0x55d6ee8. The last two belong to the [two previously rebuilt
registration handlers](../RE-010-node115-exchange-register-question/README.md).
The first is between validation and a 712-byte event allocation in
0x2c5d0f0. The slot's R_X86_64_RELATIVE addend is 0x3c07ba0.
comparison.json includes the call contexts and FDE extents. This scan
does not enumerate register-indirect calls.

The application body spans 0x3c07ba0..0x3c07de0 (FDE 0x1242f28).

* It reads the input ID at +104, copies the leading 104 bytes to
  stack +0xe0, reads the second key at +112 and clones from the
  original pointer at 0x3c07c20. The first hash uses the ID and
  words at tracker +0x110/+0x118. At 0x3c07cb0 the map at +0xd8
  gets the hash, ID and clone.
* The displaced payload test at 0x3c07d0c skips destruction only
  when subtracting the first word from zero overflows, i.e. the
  word is 1 << 63. The calls at 0x3c07d17 and 0x3c07dcd drop the
  displaced payload and the saved unwind copy respectively, both
  via [0x3d11a40](../RE-010-i3919-exchange-question-drop/README.md).
* At 0x3c07d34 the second hash uses the second key and tracker
  +0x80/+0x88. At 0x3c07d4a the map at +0x48 receives this key
  with the ID as value. At 0x3c07d4f..0x3c07d6d INC and CMOVNE
  advance +0x168. Zero becomes one, MAX-1 becomes MAX, and MAX
  stays MAX because the increment sets ZF on wrap. The return
  stores the ID then the original 104 bytes. No rollback of the
  first insertion is visible on the second insertion's unwind path.

## Implementation and comparison

The model infers a question table and outcome-to-question index.
The Question layout follows src/node115-risk-question-add. Set element
types, field names and exact dependency revisions remain hypotheses.
The unsafe static probe models a single ownership transfer from a
read-only input slot. Its saved owner is released on unwind. Success
forgets that guard before moving the original into the return. The
other exports give LLVM additional uses of the clone, iterator,
destructor and maps. They are outside the comparison.

Two independent builds agree. apply.bin is the complete unplaced
STT_FUNC. Raw equality is 547/576, outside-object-field equality
540/540. The only fields are four-byte PLT32 at +0x81, +0xa1,
+0x111, +0x178, +0x195, +0x1ab, +0x22e, +0x236 and GOTPCREL at
+0x23c, all addend -4. Three local section symbols resolve to their
unique offset-zero functions. Binding observed destinations gives
576/576. Exactly one same-sized FDE matches outside the fields.
The placed 32-byte CIE at 0x103d604 and 28-byte LSDA at 0x2f77d0
agree. The 88-byte object FDE has four extra trailing zeros versus
84 target bytes and a different length word.

The verifier rejects each single-byte bit flip, either extent change,
and a wrong role or addend per field. A wrapping increment builds to
554 bytes. Passing the input by value removes the saved copy and
builds to 488 bytes. Both negative objects are retained in comparison.json.

The same build reproduces the 512-byte clone and 213-byte drop outside
their relocation fields. Two object definitions of the drop count once.
The two hash instantiations each span 355 vs 371 bytes at 0x47172c0.
The map insertions span 1240 vs 1363 at 0x3ecdeb0 and 909 vs 924 at
0x3ecf4e0. No duplicate registration or new helper credit.

### Clone and unwind cross-check

The [risk packet](../RE-007-node115-risk-question-add/README.md) left
the clone LSDA unchecked. The application build emits the clone in the
same object. At 0x3d37ae0..0x3d37ce0 all 512 bytes agree after binding
the 17 fields in CLONE_FIELDS. These are the two malloc/memcpy pairs,
two subtree clones, two Location references and unwrap calls, two
allocation failure calls, tree cleanup, panic, two frees and resume.
Each field is four bytes with addend -4. The 32-byte placed CIE,
80-byte placed FDE at 0x125a3cc and 64-byte LSDA at 0x3047a0 match,
including the nine call-site rows. Moving each frame reference by
four bytes is rejected.

The two PC32 operands at clone offsets 0x174 and 0x183 use one
Location at 0x646f278. Following the cross-object symbol and its
R_X86_64_64 at offset zero reproduces the 24-byte record. Its target
RELATIVE addend 0x4449e9 points to the same 90 bytes of Rust source
path ending in alloc/src/collections/btree/map.rs, line 306 column
46. The verifier checks the string length and excludes the object
terminator. The GLOB_DAT symbol for 0x64df508 is memcpy. This
checks the symbol only, independent of runtime symbol resolution.

Unwind resume, panic, allocator, full map behavior, data and whole-ELF
identity remain open. No vtable reference is visible in apply. Next
resolve the payload lifetime in the inline event path of 0x2c5d0f0.

## Reproduce

From repository root on Linux x86-64 with Python 3.12, pyelftools 0.33,
rustc 1.95.0 (59807616e, LLVM 22.1.2). The event-append checker runs
cargo +1.95.0 rustc -j 4 --quiet --release --offline --locked with
-Csave-temps, ThinLTO, 16 CGUs, overflow checks and opt-level 3.
The allocator stand-in uses unresolved jemalloc symbols. This checks
objects only. No captured binary or probe was executed.

    p=research/work-items/RE-010-i3919-exchange-question-apply
    python3 "$p/verify.py" >work/question-apply.log
    cmp "$p/offline.log" work/question-apply.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    objdump -d -Mintel --start-address=0x3c07ba0 --stop-address=0x3c07de0 artifacts/node/115/hl-node
    readelf -rW artifacts/node/115/hl-node | grep '64e7e00 '
