# RE-010 · #3912 · VoteGlobal EE queue and clone callback

What do the two indirect calls per EE arm consume, and how is the queue copied?
This packet covers Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference checkout 7f21f18d2f99514a8d8d5c84635931ecb883bada with the sibling
RE-010-i3912-voteexec-dispatch evidence at 268a428b4278e30aaf1bb01a48474b2a9cc999d0.
It implements the EE leaf that the earlier typed probe left delegated.
The earlier packet's 74 effect projections and all its limitations remain
unchanged. This packet supplies one more independently tested queue operation.

## Reproduce

Use a Linux x86-64 checkout with hydrated node #115 and bytes 1.11.1 in the
local Cargo cache. The commands run from the repository root. They only
disassemble the captured ELF and execute local builds and tests.

~~~sh
q=research/work-items/RE-010-i3912-voteexec-queue
sha256sum -c "$q/MANIFEST.sha256"
bash "$q/replay.sh"
# Static checks with the archived compiler objects
python3 "$q/verify.py"
# Optional unregistered candidate for review
python3 "$q/verify.py" --candidate work/candidate-queue.json
~~~

offline.log records rustc 1.95.0 (59807616e1fa2540724bfbac14d7976d7e4a3860),
Cargo 1.95.0, GNU binutils 2.42, Python 3.12.3 and both rebuilds. The release
profile enables overflow checks and 16 codegen units. Builds use one job.
The sysroot source prefix is remapped to the compiler commit so Location
values can be compared. The four binary files are unmodified ELF relocatable
members of the Cargo-built rlib, selected by STT_FUNC name and extent. The
replay checks them byte-for-byte across two independent target directories.
The Rust is original MIT code using the real bytes dependency under its
upstream license. Its registry checksum is in Cargo.lock. Use --write only
with both archives when deliberately regenerating the records.

## Evidence and inference

The sibling packet identifies native word 98, switch ordinal 78, as EE.
All addresses below are hexadecimal VAs. The first two executors use a Vec
at state+3748 and a VecDeque at state+3760. The third uses +42b8 and +42d0.
The queue operation returns the usual 1a2 success even when empty.

| Executor | Arm | Drop on true | Drop on false | Vec push |
|---|---|---|---|---|
| 28cd7a0 | 28d0789 | 28d082d | 28d203f | 2934140 |
| 538cd30 | 538fd0f | 538fdad | 53915b4 | 5428f70 |
| 5397b50 | 539ab2f | 539abcd | 539c3d4 | 5428f70 |

With a nonempty deque, EE advances the head modulo capacity, decrements
the length, and moves the 192-byte record at the old head. True discards
the record. False clears its optional field and pushes the remaining record
onto the vector. Both paths drop the field if present. The comparison checks
the conditional targets, head/length stores, 192-byte multiplier, optional
pointer test and call arguments, clear, copy and append sites in the three
executors and in the compiled Rust apply_ee. The six dynamic sites have
a common operation and receiver layout. The selected function pointer
still depends on the contents of the record.

Independent structural evidence comes from four 192-byte root vtables in
RE-002-node115-abci-root-bytes-drop and their shared visitor 37bed40. The
visitor presents fields in the order used to declare Item. The final field
leads through 646a9c0 to visitor 4514b70. That checks for a null pointer
before presenting the value at 648edf0 to the inner visitor 44fe2f0.
The vtable sizes, alignment and actual offsets are checked in field_types.

| Value | Visitor offsets in declaration order | Field sizes in decimal |
|---|---|---|
| Item | 20, 80, 94, 0, a8, 28 | 8, 20, 20, 32, 20, 88 |
| Optional inner value | 20, 50, 40, 48, 0 | 32, 4, 8, 8, 32 |

The last inner field begins at record+28. The clone callback invokes slot
zero with the data cell at +40 and the two words from +30/+38. The drop
path invokes slot +20 using those same inputs. These are the clone and
drop ABIs of bytes::Bytes. The null vtable niche represents absence.
records.json lists 56 static-table instances linked to static_to_vec and
static_to_mut, plus shared, promotable odd, promotable even and BytesMut
shared examples. Names use the existing dep-vendored-crates-01 matches.
These are examples of compatible concrete dispatch tables. The analysis
does not establish which buffer origins actually enter this queue.
The business field names, particularly the integer roles, remain unknown.

### Link from EE to the compiler callback

The compact snapshot at 55ea030 uses the same state pointer for the two
offsets used by EE. At 55ed4e2 it calls 5b40120 on +3748. At 55ed667 it
calls 5845e40 on +3760. 5845e40 walks both wrapped portions of the deque
and calls 561b850 at 5846186, 58461c6, 5846236 and 5846266. A whole-.text
E8/E9 scan finds those four incoming edges and no RELATIVE target to the
callback. An alternate path calls 4fdbd10. In the rebuild, snapshot calls
the Vec and VecDeque clones in order and the VecDeque clone contains four
R_X86_64_PLT32 edges to the same call_mut symbol as helper.bin. This is
the basis for associating this shared state helper with the VoteGlobal EE
record. The callback belongs to the Rust core iterator implementation.
Its proposed action-wire registration has dependency rust-core. No exclusive
ownership of snapshotting or of the ABCI root descriptors is inferred.

## Comparison and controls

The single proposed window is [561b850, 561ba31), the entire 481-byte FDE
and corresponding STT_FUNC. Raw agreement is 475/481. Only the unmodified
object's two four-byte RELA fields are normalized. All 473 other bytes
agree. The PC32 at byte 471 resolves to 64a9878, a Location for
core/src/iter/adapters/enumerate.rs line 141 column 17. GOTPCREL at 477
resolves to 64df520 and then 1681da0, the addition-overflow panic. The
source Location's string pointer and the target panic message are checked.
The direct comparison of CIE, CFA, range, personality, LSDA and types passes.
The dynamic clone call through [r8] is still data-dependent.

| Control | Rebuilt / target bytes | Result |
|---|---:|---|
| VecDeque clone at 5845e40 | 1,380 / 1,203 | Different extents |
| Vec clone at 5b40120 | 950 / 950 | 157 of 926 non-relocation bytes equal |
| Vec push at 2934140 and 5428f70 | 109 / 109 each | Both agree outside RELA, already counted elsewhere |

The initial 20-byte-array interpretation for the three fields at +68, +70
and +78 of the record gives the same type size but generates 464- and
478-byte callbacks. negative.json preserves both failed builds' function
bytes. replay.sh reconstructs that control. Four Rust tests check wrap,
growth, both decisions, absence, shared-handle release and independent
snapshots. Five Python tests include mutations of every candidate byte,
every omitted relocation, the panic destination, field visitor, dynamic
drop target and conditional branch. Only the callback has a complete
source match here. The parent clone bodies, EE as an inlined branch, the
remaining VoteGlobal actions and the whole ELF are outside this claim.
No full-scope gate is requested.

The next question is which source and inlining choices explain 5845e40's
distinct alternate segment path through 4fdbd10.
