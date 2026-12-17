# RE-008 #3926 consensus missing parent action

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base b5764a8a26a96ef5b15a387432db74190888ea12. Independent MIT Rust.

## Evidence

Change types: non-ui
Proof of change: before.log shows the empty queue on a missing ancestor. voting.rs now passes reason and hash to voting/request.rs for either lookup failure. The request-aware vote API appends the parent key on acceptance and preserves the existing vote outcome even on suppression.
Test results: 95 consensus tests and 16 release vote_batches tests passed. Each profile checked 256 single-bit keys at three depths twice (1,536 calls). The static copy check passed 256/256. Omitting either payload store lost 128 keys. All 19 instruction mutations detected.
Runtime logs: after.log records source and target hashes and test lines. trace.log records ELF VA instructions, tool versions, FDEs, body digests and synthetic controls. Only independent Rust runs offline.

## Reproduce from root

    p=research/work-items/RE-008-node115-hotstuff-vote-and-qc
    for d in vote-parent-request-2e082a4 request-retry-2e20527 request-completion-2e0a925 vote-request-handoff; do
        python3 "$p/$d/trace.py" | diff - "$p/$d/trace.log"
    done
    c=src/node115-consensus
    cargo test --offline --locked --manifest-path "$c/Cargo.toml"
    cargo test --offline --release --locked --manifest-path "$c/Cargo.toml" --test vote_batches

## Observations and scope

0x2e07dc6 selects a header subobject. Its +0x48 key is copied to two stack slots. The vector OR and lane reduction skip lookup on zero. Nonzero keys go to the tree or ring at state+0x2c0. Null tree result, ring miss and out-of-bounds index all branch to 0x2e08282. On success the parent becomes the next cursor at 0x2e07f51 if timestamps permit. Thus the saved key belongs to the current edge even below the first ancestor.

The helper receives RCX pointing to rsp+0x260 and reason 4. The lookup copy at rsp+0x80 becomes return storage. A zero result exits. Otherwise 0x2e082de joins the previous batch action tail after loading the same three fields. R12 still holds high bit plus one, so adding six yields the existing tag. The test also checks unchanged vote state and suppression of the second submission with a different word.

Assume projected parent_hash already selects the correct header variant and pending_blocks represents valid map contents. The static check decodes the copies only. Tests exercise logical lookup, existing calendar and request state. The decision-only APIs still discard effects. No physical map layout, allocation, asynchronous dispatch, compiled window or gate claimed. Next identify the trigger and key source for the caller at 0x2e15a68.
