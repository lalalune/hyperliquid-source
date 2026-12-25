# RE-010 #3919 Exchange transfer spot account and fallback

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base and evidence reference a1c8816de88b97833bb7f50305ea428ca44ac5a4.
MIT Rust in src/node115-modify-window-admission/spot_account.rs,
SHA-256 dabeb71b4810c01de42d0e5d33f44da09ba133281fecb1bb6fd58515f757bb56.
Existing dependency builds retain their respective licenses.

## Reproduce

From repository root, Linux x86-64. Versions in offline.log. The locked
crate builds twice in release mode. Only reconstructed probes execute.

    p=research/work-items/RE-010-node115-modify-window-admission/transfer-spot-account
    cargo test --offline --locked --manifest-path src/node115-modify-window-admission/Cargo.toml -q
    bash "$p/run.sh" >work/i39repeat
    cmp work/i39repeat "$p/offline.log"
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: previously Spot::pair required an already chosen collection.
Accounts::pair now projects the account lookup and eager default access
before the token search. It supplies the spot callback to amount::available.

Runtime logs: offline.log lists original ELF VAs and bytes, FDE bounds,
relevant RELATIVE records and complete callee comparisons. The caller
[0x5588940,0x5588d84) adds 0x3f0 before calling 0x4716cc0.
Length zero returns null. Length one compares all 16+4 bytes at +88.
Otherwise 0x4717440 supplies the hash and 0x3ee69c0 visits groups of
16 starting at hash & mask. Each successive displacement increases by
16. Matching high seven bits select lanes in increasing order, even past
empty lanes within the group. A candidate index precedes the control
base by 8*(bucket+1). It must be below length before indexing 112-byte
entries. Only 0xff ends a failed group. RAX returns the value address.

Both hits and misses read the guard at 0x64fd9a8, initially 3. Nonzero
takes the slow call via 0x64df9f0 with RAX saved in R15. The supplied
vtable at 0x6476b20 has +24 pointing to 0x3ced300, whose normal path
calls through the first word and copies 80 bytes. At 0x64fd958 this
word relocates to 0x3d25c00, which writes [0,8,0,0] as its first four
qwords. This explains an empty deque on a miss. CMOVNE chooses the
original result on a hit. LazyLock is an inferred normal-path model.

## Results and limitations

Test results: eight crate tests passed. Probe builds and repeated logs
were identical. Rust matched a manual static branch model on 4160/4160
synthetic cases with 1460 returned pairs. Cases vary all key positions,
empty and singleton maps, collisions, deleted slots, wrapping, group
depth, tag extremes and missing tokens. Linear probing changed 720
account outcomes. A corrupt index triggered the Rust bounds check.

Rechecked existing linked bodies at the four addresses above against
complete FDEs, 205 + 363 + 300 + 50 bytes raw equal. First-bit changes
rejected in each. No masks or duplicate registrations. The IndexMap
census label says 2.7.1 while the matched probe says 2.10.0. These
bytes alone do not establish version identity. No compiled identity
claim for the new projection. The hash is a caller-supplied input.
Valid tables assumed. Exhausted malformed tables panic locally.
Synchronization internals, poisoning, panic behavior, complete vtable
dispatch and ledger writes remain outside this evidence. No gate change.
Next trace the row balance call through 0x64e7178 for mode four.
