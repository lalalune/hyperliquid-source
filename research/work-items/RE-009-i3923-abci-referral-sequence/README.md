# RE-009 #3923 ABCI checkpoint code_to_referrer sequence

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference ab47b2846f. Does the checkpoint write this field by iterating
pairs from a deque or B-tree and serializing the string first?

## Allocation

This is the FeeTracker field reached through the ABCI checkpoint.
The [fees owner inventory](../RE-004-node115-fees-owner-inventory/seeds.json)
identifies the same key, caller, call site and writer as a fees field
root. Its other FeeTracker writer at 0x56795d0 references the same
field alongside referrer_states and referral_bucket_millis. Registration
goes only to fp-fees.json. The checkpoint gains a compared callee and
no duplicate ABCI bytes.

## Observed

All addresses are ELF VAs. The 0x422ed40 checkpoint calls 0x3c13960
at 0x422ee82. At 0x3c145df the latter references code_to_referrer,
16 bytes at 0x450f00. The named path calls 0x41c6110 at 0x3c145ee.
0x3c145fd selects r15+0x8f0. The branch at 0x3c14607 chooses between
setting up tree state and calling 0x4561d20 with the other variant.
The call at 0x3c14698 selects the whole .text FDE
**[0x413d530,0x413dad5)**.

0x413d54a compares a dword with 2. One path derives the count from two
pointer spans of 48-byte rows, the other loads it from +64. At 0x413d6f9
the cursor advances by 48. 0x413d705 selects row+24 for the value.
The alternate path calls 0x37ca8e0 at 0x413d738. The two serialization
paths have distinct targets.

| Mode | Key | Value | Tuple end | String sink |
| --- | --- | --- | --- | --- |
| Direct | 0x41d35d0 | 0x41cf6c0 | 0x41d3f60 | 0x41c6110 |
| Buffered | 0x41d31e0 | 0x41ce910 | 0x41d4150 | 0x41c6610 |

0x41d369f loads the pointer at key+8, followed by length at +16.
Both value writers additionally call through 0x64e4d08, the hex
adapter slot also seen in the agent and nonce writers. The verifier
checks the four element writers' call lists.

## Reconstruction and controls

[referrals.rs](referrals.rs) tests a borrowed hybrid map of String to
a 20-byte identifier using the [token probe](../RE-009-i3923-abci-aqav2-token/)
and the existing quote-token harness. This is consistent with the
[tracker model](../RE-001-node115-fam-a-type-drop-glue/harness/l/src/trackers.rs).
The field alone cannot identify all source types. The retention vector
is only a harness input. It keeps function pointers to the two String
tuple methods so LLVM does not promote the key to two arguments.
Without that retention the scratch build produced 1,498 bytes.

The iterator delegates length to the active variant and keeps the tree
step out of line. The scratch rmp-serde copy adds only inlining hints.
Sequence element emission and compound conversion inline, newtype
dispatch and tuple element emission stay separate. Removing the
size_hint inline hint changes the initial comparison to a qword.
The extent stays 1,445 bytes but 261 fixed bytes differ. Adding a
word to User changes the stride to 56 and breaks 11 fixed bytes at
the same extent. The verifier tests every fixed byte, each destination
operand and both one-byte extent errors.

## Replay

Linux x86-64, Rust 1.95.0, Python 3.12, Capstone 5.0.7, pyelftools
0.33. Release opt-level 3, overflow checks, ThinLTO, 16 CGUs, four
jobs, -Csave-temps. serde 1.0.228, rmp 0.8.14, rmp-serde 1.3.0.
Use fresh roots. The locked fetch is optional with a warm cache.
No linked program runs.

```sh
p=research/work-items/RE-009-i3923-abci-referral-sequence
objdump -d -Mintel --start-address=0x3c145d8 --stop-address=0x3c146ab artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x413d530 --stop-address=0x413dad5 artifacts/node/115/hl-node
python3 -B "$p/rebuild.py" work/ref-a --fetch
python3 -B "$p/rebuild.py" work/ref-a
python3 -B "$p/rebuild.py" work/ref-b
python3 -B "$p/verify_referral.py" work/ref-a work/ref-b >work/ref.log
cmp "$p/offline.log" work/ref.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For the initial capture append --save to the verifier. On the
unregistered base run `bash "$p/register.sh"` and `make catalogue`.

## Result and remaining gaps

Both builds agree. Of eight same-length FDEs only the selected one
matches the full compiler STT_FUNC outside relocations. 1,369 of
1,445 bytes agree raw and all 1,361 fixed bytes agree. The only masks
are twelve PLT32, eight GOTPCREL and one PC32 four-byte operands with
addend -4. [census.json](census.json) records each binding. The placed
CIE and FDE agree, as do 57 raw LSDA bytes. Overflow source paths
differ and three preceding attributes shift encode.rs from 525:17 to
528:17. No vtable reference identified.

The compiler tree call goes through a five-byte tail jump. The verifier
follows its PLT32 symbol in each build and omits the build-specific
Rust hash suffix from the recorded name. The iterator body is 507
bytes against 539 at 0x37ca8e0. String elements are 284 vs 314, hex
elements 405 vs 357, tuple ends 504 vs 489 and 346 vs 324. Array
length, reserve and sequence end match outside their relocations.
[offline.log](offline.log) retains all helper lengths. Only the
sequence receives credit. Helper identity, deeper calls, final
placement and whole-component identity remain open.
