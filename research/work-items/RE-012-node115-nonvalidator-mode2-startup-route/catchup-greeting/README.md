# RE-012 #3927 mode-2 connector input and state admission

Component node-runtime. Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f7889387f6ba2450e0b0960db0bc94aef647f160. Independent MIT Rust.

## Reproduce

From repository root using the tool versions and locks in tests.log.

    p=research/work-items/RE-012-node115-nonvalidator-mode2-startup-route
    python3 -B "$p/catchup-greeting/trace.py" | diff - "$p/catchup-greeting/trace.log"
    bash "$p/catchup-queue/replay.sh"

The latter runs two locked debug builds including nonvalidator_startup,
the preceding queue comparison and a separate runtime candidate suite.
tests.log contains filtered offline output. No captured execution.

## Proof of change

Previously the state exchange required a caller-selected group and a
connected stream (before.log). The mode-2 path stopped after peer selection.
CatchUpPeers::request_state in src/hl-node/src/cli.rs now consumes that
peer and supplies the specific endpoint, outer budget, greeting and reply
limit to an injected exchange. The decoded result enters the same admission
code as the existing stream via src/node-runtime/src/connections/startup.rs
and its connections.rs export. The callback owns transport and enforcement
of deadlines and limits. The caller supplies trust decisions.

## Evidence

ELF VAs in hex. trace.log retains FDE hashes, file offsets, raw bytes,
data, target projections and counterexamples. Following checkpoint-handoff,
2af4ce0 stores 0100 little endian at child+58. The low byte selects state
zero. 2af4ce9 clears +5a. Thus the word moved at 2ad7190 is 0001.
The mode and group at +54/+55 reach +217/+218, independently of config
split_client_blocks. The selected IP goes to +208. A zero word at +215
selects port index zero and initial connector state. The chain carried at
+7a stays separate from the port index.

Reuse the four-copy observation from RE-012-node115-gossip-state-admission.
For normal memcpy returns, the 4e0-byte span from +98 follows a 70-byte
timer prefix in the 550-byte aggregate. The projection materializes the
selected lanes. At 2ad7ff7 the input at +a80 therefore holds IP at +1e0,
port index at +1ed and greeting at +1ef. 2b68058 indexes 607018, yielding
4001. 2b6841e supplies the greeting via 27013e0 and 232b9b0. Given
successful allocation, 2cd8270 emits bytes 01 00 00 into a three-byte
buffer. The selector at 2ad7cfc picks binary64 60.0 for conversion via
64e0f70. See RE-012-greeting-deadline-115 for conversion and the separate
chunk timer. 2b686fc selects 4,000,000,000 for reader and decoder.

The response table 603fac and gate branches agree with the prior state
admission packet. The integration test starts from a split override,
including a root without a successful status. It checks exact bincode
bytes, rejects a live response, admits a synthetic linked payload with
injected approvals, short-circuits left refusal and rejects a changed
blob despite approvals. The digest test exercises existing code. It
does not independently establish digest equivalence.

## Results and limits

One projected endpoint fixture, six effective input/encoder/selector
corruptions and one unchanged neighbor at 2ad7d52. The initial assumption
that this adjacent byte selected the port failed. The low byte at 2ad7d51
changes it to 4002. Three projected quorum pairs distinguish both branch
inversions. The queue replay covers 792 selections per build. No compiled
byte match, normalization, registration or acceptance gate. Decoding,
scheduling and trust remain provider boundaries. Next trace how the ready
payload reaches the decode worker and EVM checkpoint receiver.
