# RE-005 · VoteGlobal MessagePack maps with an inline Vec write

Issue #3912, action-wire, vendored-crates. Linux x86-64 hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Only static reads of the captured ELF. Addresses below are virtual.

## Finding the caller

The [previous map study](../RE-005-i3912-tagged-vote-rmp/README.md)
identified 24 keys under 0x46c3d40. Here the same indices select arms
under 0x46bae40. The dispatcher subtracts 20 and uses index 77 on
unsigned underflow. The LEA at 0x46bae65 gives table base 0x7d71e4.
Each signed dword is relative to that base. verify.py replays each
arm from arms.tsv including the argument moves, call and jump to
0x46bd270. DD forwards R14, the other 23 add eight first.

The callees store 0x82 directly into a Vec, writing the MessagePack
two-entry map marker. The slow path calls RawVecInner reserve at
0x43bd910 with a one-byte element and alignment one. The first entry
goes to 0x41b54b0. For the second, the wrapper loads a key at +123,
sets ECX to its length and calls the writer at +146. The complete
compiler functions for the first entry and map end (0x41abc10)
match their respective targets outside relocation fields.

## Separating the instances

The locked Rust probe builds the repository's Action model with four
MessagePack entry points and a Vec<u64> reserve consumer. The latter
keeps multiple allocation layouts live. In a control build omitting
reserve_words the jj wrapper was 327 bytes, with a shorter reserve
call sequence. The retained build gives the 338-byte wrapper including
the slow path. No vendored code changes are made. These are code
generation observations, without a claim about the original build flags.

There are 25 compiled tagged wrappers of that length. The key h lacks
a selected arm. All 24 selected wrappers agree outside their eight
relocations. The compiler literal, target literal and immediate length
must agree. The relocation naming the second entry must lead to a full
function matching the target writer. JJ (320 vs 254 bytes), l (1286
vs 278) and x (958 vs 278) fail that check and are excluded. The other
21 records use separate compiler symbols. Their unlinked bytes alone
distinguish only three key lengths.

At index 58, 0x46bbc23 calls 0x4725f70. Its jj call at 0x4726002
reaches 0x41b4b40. Both string calls reach 0x41c6610 and both unsigned
calls reach 0x3d51450. Each pair also shares a symbol in the selected
compiler entry. The overflow references resolve to rmp-serde/src/encode.rs
and slot 0x64df520. The earlier [generic entries](../RE-005-i3912-rmp-byte-entries/README.md)
branch to +110 at +56. Here the branch lands at +115. Its displacement
is part of the compared code. No exact original payload type is inferred.

## Bounds and controls

The 16-byte wrapper LSDAs agree including the cleanup for [98,151)
at +300. No metadata bytes are counted. Of 22 registered complete
functions, zero are raw-equal, 22 match outside relocations and zero
are unmatched. The 22 symbols have four distinct unlinked byte strings.
Of 7,366 bytes, 6,673 agree raw and all 6,670 non-field bytes agree.
All 174 relocation fields are checked against destinations. Each byte
is flipped separately to verify that comparison or destination checks
detect it. No whole-module or acceptance gate result follows.

## Replay

From repository root with the pinned ELF, make fde-index, Python
Capstone and Rust 1.95.0 with x86_64-unknown-linux-gnu installed,
run the following. The optional --emit flag regenerates the records,
compiler archive, shard and index. Normal replay compares them.

    p=research/work-items/RE-005-i3912-vec-vote-rmp
    python3 "$p/verify.py" > /tmp/vec-vote-rmp.log
    cmp "$p/offline.log" /tmp/vec-vote-rmp.log
    python3 -m unittest discover -s tests -p test_vec_vote_rmp_115.py
    python3 tools/byte_window_overlaps.py
    make catalogue-check
