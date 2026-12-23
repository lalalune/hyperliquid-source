# RE-005 #3912 delayed-action JSON sequence framing

Linux x86-64 action-wire, node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
Independent MIT Rust in `src/node115-signed-action-four-field/src/delayed_json.rs`
exported from lib.rs. The base crate wrote delayed records but had no JSON
sequence reader. This adds the framing after the opening bracket, given
successful recursion entry and caller-supplied child readers.

## Reproduce

From the repository root run
`bash research/work-items/RE-005-i3912-action-wire-ownership-delayed-envelope/sequence-framing/replay.sh`.
See validation.txt for Linux versions and offline results. Uses the unchanged
crate lock, default debug build, no added dependencies, and the parent's
static Image parser with Capstone x86-64. Writes Cargo outputs and scratch
files in work/. Only independently compiled Rust runs. No target execution.

## Evidence

[target.txt](target.txt) records ELF VA, bytes and decoded instructions.
read.py checks the digest and selects .eh_frame FDEs corroborated by the
unwind index. Full hashes cover four bodies. Excerpts cover the vector
xref 0x2676091, decoder branches and both complete delimiter helpers.
No seeds were available. The [parent](../README.md) establishes the field
names by the map dispatch and field tables. The sequence calls the same
children in this order, after the 0x5b branch at 0x1f5ac21.

| Index | Inferred field | Availability call | Child call | Destination |
|---|---|---|---|---|
|0|user|1f5b3a3|1f5b414|1e3e180|
|1|action|1f5b54f|1f5b628|2bd34f0|
|2|id|1f5b842|1f5b947|1e5d850|
|3|is_frontend|1f5b975|1f5b9a7|1e3e5e0|
|4|expires_after|1f5b9ce|1f5ba00|22a3220|
|5|broadcaster|1f5ba32|1f5ba5f|22ec630|

All six availability calls reach 0x1dbe700. The first flag is initialized
at 0x1f5b393. A closing bracket returns no element. Absent slots pass
indices 0 through 5 in edi to 0x2cf1300 at 0x1f5b91b, 0x1f5bc8a or
0x1f5bf43. Thus an optional expiry still occupies a position. A selector
of 2 at 0x1f5bac3 also enters the length-five branch. The adapter assumes
successful readers supply valid values and leaves selector checks to them.

Both helpers use mask 0x100002600 (HT, LF, CR, space). Before the next
child, EOF selects 2, missing comma 7, EOF after comma 5 and comma before
']' 0x15. After child six, 0x1f5bbc0 jumps to the path calling 0x1d77cf0
at 0x1f5b46f. It consumes ']' on success and distinguishes EOF (2) from
comma followed by EOF (0x16), comma then ']' (0x15) and other surplus
input (0x16). The result tag check at 0x1f5b4a2 preserves prior child
failure. Names for errors are inferred from branches.

## Implementation and comparison

The callback returns bytes consumed or the child error. InvalidWidth guards
the adapter only. The replay independently reads immediate operands from
the static excerpts for 256 next bytes in four contexts (between children
and at end, each before and after comma). It compares syntax codes, short
length, next-child entry and successful close. The branch model is a manual
interpretation of those instructions. The tab-bit mutation in a temporary
copy must fail at byte 9. An initial comparison harness reversed multi-byte
immediates (117440512 versus 7 at byte 0). Correcting the little-endian
reader resolved it without changing the implementation.

## Results and limitations

49 base tests, 52 after, 1024/1024 delimiter cases agreed. No native ABI,
cleanup cursor, complete value parsing, map mode, formatted errors, second
decoder, linked call/data identity or two-build comparison claimed. No masks,
registrations or gate changes. Next, bind the map's duplicate checks and
missing-field order to the same field readers.
