# RE-012-i3911-requester-outcome: what #115 does after asking peers (0x5a79730, tag 0x12)

- Component ID: `transport` (issue #3911)
- Target release and full SHA-256: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: origin/main `7e6d6194e5`
- Claim status: observation (replayed #115 bytes and static reads) and an implementation tested against it:
  `requester_result` and `requester_record` in `src/net-utils/src/tcp/peer_response.rs` (feature
  `peer-response`) reproduce the 8 rows that `ask_peer` outputs can produce.
- Scope included: three slices of the consensus requester future `0x5a79730..0x5a7b155`, each up to its
  channel send at `0x5a7a968`:
  - the empty selection, from `0x5a7a4d6`;
  - a first response, from `0x5a7a48f`;
  - a select error, from `0x5a7a516`.

  Also included: the `rpc_client_get_peers` read at `0x5a7a163..0x5a7a1b7`, and the Err serializer jump table
  `0x939740` in `0x5a72eb0` for the six tags involved.
- Excluded:
  - the byte-level rebuild of `0x5a79730`, which belongs to lane i3926 (see
    [RE-008-i3926-rpc-request-5958ef0](../RE-008-i3926-rpc-request-5958ef0/README.md) and
    [RE-008-i3926-rpc-producer-5b311b0](../RE-008-i3926-rpc-producer-5b311b0/README.md));
  - the bodies of the record writer `0x4e3e230`, of `0x5a59800` and of the send `0x581b6b0`;
  - the profiled read `0x4f266f0`;
  - the log path at `0x5a7ab33`;
  - unwind paths;
  - wiring hl-node through `ask_peers`.

  No byte window or progress gate changes.

## Question

[RE-012-i3911-peer-ask-producer](../RE-012-i3911-peer-ask-producer/README.md) found that an empty selection
skips the select and stores `r14b = 0x12` at `0x5a7a505`. It also found that `0x5a79730` loads
`rpc_client_get_peers`. It established the role of neither. What does tag 0x12 mean, what reaches it, and what
does the future record and send afterwards?

## Reproduce

```bash
python3 research/work-items/RE-012-i3911-requester-outcome/verify.py --self-test
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --features peer-response --lib peer_response
bash research/work-items/RE-012-i3911-requester-outcome/mutations.sh   # from the clone root
```

`verify.py` uses `tools/x86_115.py` on the pinned bytes, offline; the binary is never executed. Each case starts at
its entry with scripted registers and memory and stops at `0x5a7a968` before the send. Scripted, with inputs
recorded in [records.json](records.json):
- `0x5a59800` (called at `0x5a7a674` with `r15`);
- the record writer `0x4e3e230` (called at `0x5a7a772`), which records its arguments, the borrowed record and the lock
  byte;
- the sized free through slot `0x64df4a0` (resolving to `0x635de30`);
- the word at `0x64f01d8`, which is 0, so the error arm skips the log path at `0x5a7ab33`.

Output: [offline.log](offline.log), [vectors.tsv](vectors.tsv), [mutations.log](mutations.log).

## Evidence

**Tag names (static).** The Err serializer `0x5a72eb0` dispatches on the tag byte through jump table `0x939740`. The
arms load these literals:
- `0x10` `Equivocation`
- `0x11` `RpcNotFound`
- `0x12` `RpcNoPeerResponse`
- `0x13` `RpcPeer`
- `0x14` `RpcBadResponse`
- `0x20` `RpcRequest`

The names agree with
[RE-008-node115-consensus-error-ref-debug](../RE-008-node115-consensus-error-ref-debug/README.md). The `Rpc requester
response` writer reaches this serializer through the Result serializer `0x59f6ce0`, which writes `"Err"` when the flag is 2
([RE-001-node115-clocked-writers](../RE-001-node115-clocked-writers/README.md)). The `PeerReply` variants of
`ask_peer` are therefore `RpcNotFound` (0x11), `RpcPeer` (0x13) and `RpcBadResponse` (0x14), with the response as
the Ok niche 0x2e.

**Observations (10 cases, [vectors.tsv](vectors.tsv)).**
- **Tag 0x12 is the outcome when no peer answers.** The empty selection stores `0x12`. So does every select error:
  tags 0x10, 0x11, 0x13, 0x14 and 0x20 all become `0x12` at `0x5a7a5d5`. First the error is dropped. Its buffers are
  freed for 0x13 and 0x20 (one) and 0x10 (two); 0x11 and 0x14 own none. The original error is not kept or recorded.
- **One record, `Rpc requester response`** (`0x93b6dd`, 22 bytes, stored at `0x5a7a70d`/`0x5a7a71c`), is written
  through `0x4e3e230`. The call happens with the lock byte at `[state+0x38]+0x10` held (1 during the call, 0
  after). The writer gets `+0x18` of that object and the 40-byte context at `state+0x68`.
  - A response has flag 1, its length, and the 32 bytes at `+0x190` of the last 0x1b0-byte element. These are the
    `VerifiedPayload::hash` of [RE-012-i3911-peer-response-conversion](../RE-012-i3911-peer-response-conversion/README.md).
    An empty response has flag 0.
  - `0x12` has flag 2 and a pointer to the result.

  This is the same shape as the exchange's `Peer response` record.
- **Send.** Every case then increments `[state+0x48]+0x10` and adds 2 to the counter at `[state+0x40]+0x1c0`
  (`lock cmpxchg` at `0x5a7a907`; it branches off if bit 0 is set or if the value is -2). It then calls
  `0x581b6b0` with `[state+0x40]+0x80` and a message at `rsp+0x80`:
  - for a response: the vector (capacity, pointer, length) followed by the 40-byte context;
  - for `0x12`: the word `0x8000000000000003` followed by the 40-byte context.
- Frees in every case: the buffer at `state+0xe8/+0xf0` when its first word (the size) is nonzero. For a response, the select's
  remaining-futures vector (`rsp+0x30`, capacity × 8). For the empty selection, the producer's vector
  (`state+0x128/+0x130`) when its capacity is nonzero.
- Executed: 206 distinct instructions of `0x5a79730`.

**The `rpc_client_get_peers` read (static).**
- At `0x5a7a163..0x5a7a1b7` the future builds `{0, &"rpc_client_get_peers", 20}` at `rsp+0x80`
  (`0x5a7a172`, `0x5a7a181`, `0x5a7a18d`). It passes this in `rcx` to `0x4f266f0`, with `rsi` =
  `[[state+0xb8]+0x10]+0x140` and `r9` = `0x64b8d68`.
- `0x4f266f0` first tests the byte at `rsi+0x20`. When it is zero it calls `0x4fc62e0` directly.
- The result goes through `0x4e37090` to the vector of 20-byte records that the producer `0x5b311b0` filters
  (`0x5a7a1dc..0x5a7a262`). When `state+0x100` already holds a value (not the niche `0x8000000000000000`), that
  value is used instead and the read is skipped (`0x5a7a15e..0x5a7a1ca`).
- Inference, not established: this is a profiled read of the peer set with a named action. That matches the
  name/file key of [RE-012-node115-lock-profiles](../RE-012-node115-lock-profiles/README.md) (`compute_read/{action}`,
  tag 0 for a name). `rpc_client_get_peers` would then be the action label of the timing observer, not a peer
  address or a wire string.

Byte-patch controls (`--self-test`). Each changes the observations:
- `0x5a7a505` `mov r14b,0x12` → `0x13` changes the 2 empty cases.
- `0x5a7a5d5` `mov r14b,0x12` → `0x13` changes the 5 error cases.
- The record's Ok test `cmp [rsp+0x208],0x2e` → `0x2f` (`0x5a7a699`) changes the 3 response cases.
- The element scale `imul rdx,rdx,0x1b0` → `0` (`0x5a7a6c6`) changes the 2 nonempty responses.
- The message niche `lea rcx,[r13+3]` → `+4` (`0x5a7a8bd`) changes the 7 `0x12` cases.

## Implementation

In `src/net-utils/src/tcp/peer_response.rs`:
- `NoPeerResponse` (tag 0x12, `RpcNoPeerResponse`);
- `requester_result`, which maps the select output to the payloads or to `NoPeerResponse` (no peer selected, or every
  ask failed) and drops the futures the select left;
- `RequesterRecord`/`requester_record`, which give the record's length and last hash, or the error.

The test `peer_response/requester_outcome_115.rs` reads `vectors.tsv`:
- The 8 rows whose input `ask_peer` can produce (empty selection, responses of length 0, 1 and 3, and errors 0x11,
  0x13 and 0x14) must give the row's result tag, record flag and word, last hash and message kind.
- The 2 rows with tags 0x10 and 0x20 must show the same `0x12` outcome.

[mutations.sh](mutations.sh) applies 6 mutations: 4 in the code (error kept as a response, empty selection as a
response, first instead of last hash, a length of at least 1) and 2 in the vectors. All 6 build and fail the test
([mutations.log](mutations.log)).

## Results and limitations

- 10 cases replayed and 5/5 controls change the observations. Rust reproduces 8/8 comparable rows, and 6/6
  mutations fail the test.
- This is behaviour evidence only. There is no byte window, extent status or gate change.
- The types of the context, of the message and of the channel belong to consensus (lane i3926). So does the meaning
  of the niche word `0x8000000000000003` in the message enum. The send `0x581b6b0` is not replayed. The add-2 counter
  matches an unbounded-channel message count, but that is an inference.
- `0x4f266f0` is not replayed, so the role of `rpc_client_get_peers` stays an inference (above). The state buffer at
  `+0xe8` is unidentified.
- hl-node does not yet call `ask_peers` or `requester_result`.
- The packets [RE-012-i3911-peer-ask-producer](../RE-012-i3911-peer-ask-producer/README.md),
  [RE-012-i3911-peer-select-ok](../RE-012-i3911-peer-select-ok/README.md) and
  [RE-012-i3911-peer-response-conversion](../RE-012-i3911-peer-response-conversion/README.md) pin
  `peer_response.rs`. Their pins were refreshed after the `peer_response` tests passed (5/5) and their
  `mutations.sh` scripts were re-run. All three `mutations.log` files are byte-identical.
