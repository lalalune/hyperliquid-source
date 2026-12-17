# RE-010 #3919 exchange funding through recursive local joins

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base and Rust input ed8ccd93bd64d4327bb4b40fe4b8294aca878fc9. MIT probes.

## Reproduce

From repository root with the offline Cargo cache and tools listed in the log.

    d=research/work-items/RE-010-node115-exchange-funding/local-join
    bash "$d/run.sh" >work/join.log
    diff -u "$d/offline.log" work/join.log
    (cd "$d" && sha256sum -c MANIFEST.sha256)
    cargo test --offline --locked --manifest-path work/i3919/snapshot/src/exchange/Cargo.toml --target-dir work/i3919/build --test funding_settlement

The checkout's locked exchange build failed because latency-ema-projection
needs checkpoint-clock-text and vendored zmij. Resolve the actual path
dependencies using offline Cargo metadata on a git archive in ignored
work only. Both original and resulting lock hashes appear in the log.
At this base make verify passed and make catalogue-check reported
"Stale catalogue: README.md; run make catalogue" outside this packet.

## Evidence

Change types: non-ui

Proof of change: serial-collection ended at one account. Keep its transferred
height-two rate tree and exchange entry, then traverse the local join for
two to four accounts. ELF VA 0x3d9cbb9 supplies a minimum of one. At
0x3ebf5df half the length meets this minimum. With dl zero, a remaining
budget of zero falls back to mapping, otherwise both children inherit
the halved budget. Observe the right task enqueue at 0x3b8b9c9, left
recursion at 0x3b8ba7d and local right recursion at 0x35c51da. Compare
both 24-byte results with the returned pair before list concatenation.
Three users with budget one produce chunks of one and two, versus
three singles with budget two. The 152-byte input stride and 104-byte
copy stride differ.

Test results: 84 static rows compared with exchange FundingLedger in
both profiles. Equal sizes 3 at key 20000 produce two payments of
208007 and charge user 1 the residual 416014. Opposite sizes cancel.
The first nonzero-only pair check missed a redirected count store into
the tail field. Comparing all 48 bytes catches it. Moving the copy
check before memcpy also catches a shortened row before bad data
reaches the account lookup at 0x4717f4e. Incorrect input stride rejected.

Runtime logs: [offline.log](offline.log) contains FDEs, bytes, hashes,
chunk offsets and input key, budget, sizes followed by unsigned sum,
record count, absolute total, touched count and first ID, user/payment
pairs and final cross balances. Rust reads only the input prefix.
Static interpretation assumes a current worker (FS load supplied),
initialized wake flag, local LIFO pop contract at 0x432bd30, allocation,
copy, release and diagnostic contracts. No contention, steal, unwind,
compiled identity, masks, registration or gate claim. Next check the
actual queue pop and distinguish physical order from address order.
