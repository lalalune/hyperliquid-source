# RE-005 | Replay Block and Tx dispatch in the serialization fork

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at source base 3fb5c360be20e0b5758f269b7504acbd4835f1c4.

## Evidence and reproduction

Change types: non-ui
Proof of change: before.log shows the missing ReplayWire import when running
the new integration test alone on base. src/bincode-fork/src/de.rs and
enc.rs now compose the existing Block and attachment codecs for replay.
Runtime logs: check.log includes tools, hashes, FDEs, raw instructions and
the offline comparison. From repository root run

    bash research/work-items/RE-005-node115-bincode-fork-codec/replay-envelope/check.sh

Static ELF VAs only. Three calls from 4e49490 reach 4eff5f0. Its compact
u32 reader 5821150 selects 4fb7760 then 4e052f0 for zero and the blob
path 5824b60 for one. Other tags reference 19 bytes at 919611 and the
range at 451270. The attachment option points to 9174b5. The separate
writer FDE 4fb5ce0 loads tags from 459e6c and 45a05c into 5821f30.
59681d0, 5967060 and 4e055d0 precede raw attachment presence stores
4fb5de4 or 4fb5f1a. Only presence reaches 5b56e10. Tx length uses
5822910. See RE-017-node115-replay-wire-{writer,payload-codec} for
the independent frontend and sibling client-success-writers for children.

## Comparison and limitations

Test results: 78 passed in each locked offline profile. diff.rs compares
acceptance, unread length and cumulative charge against decode_replay_frame
for all prefixes of four literal fixtures at limits 0 through 700 with
initial charge 7. All 293719 cases agree, including 1786 successes checked
against both input bytes and encode_replay_payload. Also checks initial
charge overflow, six Tx lengths through 65536, and nested timeout proof
with two attachments. Removing one block byte breaks the presence test.
Integration tests check widened tag and length normalization, bad option,
invalid tag, short slice writes and blob limit precedence.

Shared primitives limit independence. No captured execution, native ABI,
allocation, indirect helper closure, machine code comparison, normalization
mask, registration or gate claim. Calendar construction still requires a
callback. Next connect the verified date leaf to generic slice decoding.
