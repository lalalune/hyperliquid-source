# RE-009 #3923 abci recheck iterator key into pending history

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at 74956ac000620c692e3a6a5d251fd8aa8e857cdf. Static ELF VAs only.

## Evidence

Change types: non-ui
Proof of change: before.log captures the focused cargo test in check.sh
after adding the test and enabling the producer feature on base. Previously
only tests joined the gates and copied heights into a second API. The
default RecheckContext::apply in src/node115-digest-vote-admission
now takes the materialized inputs and owns the whole pass. The two
already locked local test dependencies become library dependencies.
The feature keeps the existing standalone rustc search comparisons
buildable without linked crates. No new packages or lock changes.

Runtime logs: from repository root with assertions enabled

    r=research/work-items/RE-017-node115-digest-vote-admission/recheck-producer
    python3 -B "$r/key.py" | diff -u "$r/key.log" -
    bash "$r/check.sh"

Test results: key.log includes both complete decoded FDE hashes and
28 selected instructions, each with a rejected last-byte mutation.
check.log selects version, input hashes, gate and caller controls,
test summaries and comparison results. Both profiles passed 19 tests
each plus Clippy. The prior standalone 509 and 455 byte comparisons
still match after five memcmp placements each. The initial cargo fmt
--manifest-path src/node115-digest-vote-admission/Cargo.toml --check
reported only unchanged lib.rs:48 (format.log). Changed files pass
rustfmt. Checkout prefixes removed.

## Mapping and limits

The previous recheck-rows packet treated the first 72 bytes as staged.
0x5374018 returns a key pointer in RAX on the nonempty path. Neither
descriptor arm writes RAX before 0x53740c3 reads the word. The save
at stack +376 survives the candidate scan, with no overlapping direct
RSP-relative write. On success 0x5374a31 reloads it to stack +16.
Both append edges use the same first SIMD lane at 104 times the row
index. The pointer at output +8 becomes caller R12. After the stop
check at row +8 the caller reads row +0 into R13, passes it to
0x4dbe1e0 and subtracts 50000 with saturation for 0x5376f80.
This assumes ABI preservation, valid live headers, successful reserve
and no indirect mutation of the saved key. See recheck-replay in
RE-017-node115-digest-reference-handoff for tracker identity and the
two digest-producer gate packets replayed by check.sh for comparisons.

The test uses weights 2 and 1. Exactly two thirds fails even with both
short keys. One of two short keys fails at half but passes one binary64
step below it. Changing only the stored total also changes the winner.
Signed zero and NaN exercise bypass and unordered branches. 65 winners
promote pending storage and remove height zero from history while
preserving its pending entry. A forced interruption on the first key
checks that the last selection is already visible before any pruning.
This is a Rust order control only. Valid materialized sets, stable
snapshot and logical ordered maps assumed. Authentication, construction
of weight views, native clone/drop, physical tree identity and full
caller bytes remain open. No new registration or gate. Next resolve
the removed prefix's selected-candidate lookup and returned key stream.
