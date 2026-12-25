# RE-010 #3919 Exchange transfer account selection

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Base 2fa41af074379a164f76d22bfc6079c9053df532. No changes to this
crate or work item through 3ecac6868a1a2256ec9df952ff54ecc394434391.
Tested src/node115-modify-window-admission/transfer.rs SHA-256
820670b9d551f732837d59fa0b0e2606a5f5fbf9f49de4c22e8b7db4f2db1791.

## Reproduce

From repository root with Rust 1.95.0, Python 3.12.3, Capstone 5.0.7
and binutils 2.42. Only the reconstructed code runs.

    p=research/work-items/RE-010-node115-modify-window-admission/transfer-account
    cargo test --locked --offline --manifest-path src/node115-modify-window-admission/Cargo.toml
    bash "$p/run.sh" >work/acctreplay
    cmp work/acctreplay "$p/offline.log"
    sed 's@work/account3919@work/account3919-b@g;s@python3 .*@true@' "$p/run.sh" | bash
    cmp work/account3919{,-b}/probe
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: admission::begin_transfer stopped at unequal endpoints.
transfer::account_allows_transfer now resolves the next gate for both
layouts. A false result finishes with zero after the existing charges.

Runtime logs: offline.log records original ELF VAs, FDE hashes, six caller
edges, bytes for [0x558076f,0x55808b2) and [0x5580d9f,0x5580eea),
and both zero exits. Each copies 16+4 key bytes. CMP from zero against
state+0x1588 or +0xa18 overflows only for the signed minimum. JNO selects
0x57f8ff0, where a nonzero return continues. On overflow the adjacent
root and height words select an inline search. A null root continues.
Keys at node+0x7f0 have stride 20 and count u16 at +0x8ce. The GOT
entry 0x64dfb50 resolves to memcmp. Positive results advance, equality
finishes with zero and negative or exhausted scans descend through
+0x8d0+8*index unless height subtraction borrows. A leaf miss continues.
The branch at 0x5580844 takes equality while 0x5580e73 takes inequality.
Output stores leave bytes 2..8 unchanged.

Test results: eight existing tests passed. Two release probe builds were
byte-identical and repeated logs agreed. A manual reduction of the decoded
branches and stores agrees with Rust on 6,800 cases per layout including
3,000 zero exits each. Inputs vary all 20 key positions, signed-minimum
neighbors, high helper bits, missing roots, internal hits and all four
leaf slots. Inverting the decoded equality decision breaks 480 cases per
layout. The reduction assumes normal helper return and valid sorted trees.

## Limits

The borrowed node and account interpretation are inferred. No allocator,
native type identity, helper internals, malformed tree behavior or further
ledger effects claimed. No compiled target match, masks, registry or gate
request. Next trace amount selection and the order of the two ledger calls
after 0x55808b2. The other layout diverges at 0x5580eea.
