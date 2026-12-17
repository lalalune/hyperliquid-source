# RE-012 — Which listener decisions send ABCI greetings?

Component `node-runtime` on Linux x86-64 node #115, 105,896,032 bytes,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.
Addresses are linked virtual addresses in hexadecimal.

## Evidence

Change types: non-ui

Proof of change: [records.json](records.json) preserves FDE offsets, ends,
body hashes, instruction bytes, data checks, edges, relocation slots and
signed dispatch entries. The scope is the registered 2ad0db0 handler and its
two writers. [Listener policy](../RE-012-node115-gossip-listener-policy/)
establishes who reaches this path and
[connection limits](../RE-012-node115-connection-limits/) binds the
rejection reasons. [connections.rs](../../../src/node-runtime/src/connections.rs)
implements the reply decisions in serve_gossip_greeting. Its admission
prefix is shared with admit_gossip_stream.

Test results and runtime logs: [validation.txt](validation.txt) records the
verifier and selected real offline Rust test output. The
[loopback tests](../../../src/node-runtime/tests/gossip_listener_replies.rs)
use synthetic records, local IPv4 sockets and the rebuilt client and server.
They inspect raw payloads, require EOF on silent close, preserve the next
frame after success and check the existing claim after a failed send.
Only rebuilt code ran. No public networking, captured executable, chain
state, keys, hosted CI or containers were used.

## Observations

| Condition | Selected branch | First payload qword | Wire writer and tag |
| --- | --- | --- | --- |
| State requested without quorum | 2ad17ab to 2ad1cdd | 2^63 + 1 | 582059f writes 2 |
| Verification failed | 2ad185f to 2ad1917 | none | no reply |
| Capacity or membership denied | 2ad1888 to 2ad1ac9 | 2^63 + 3 | 5820584 writes 4 |
| State quota exceeded | same, reason 2 | 2^63 + 4 | 582065d writes 5 |
| Per-IP acquire failed | 2ad20e9 to 2ad23e7 | none | no reply |
| Live request admitted | 2ad298c to 2ad2ba8 | 2^63 + 2 | 2cd6f9a writes 3 |
| State request admitted | 2ad299e via 64e7350 | supplied by 4fba2f0 | delegated |

At 2ad1880 the reason helper returns 3 to continue. Otherwise 2ad1c80
tests the saved reason for equality with 2 and adds that bit to the value
for capacity. The no-quorum branch increments 2^63 at 2ad1d99. Both
branches call 5a64350 through 64e7330. Verification failure jumps over
that call at 2ad1a84. The failed count acquisition logs the already
connected message, then reaches cleanup without entering the sender.

5a64350 copies a 98-byte stream and a0-byte greeting into one 138-byte
region (hex sizes). The two task constructors 5aa6ca0 and 5aa7320 reach
5965080 and 5965a50. Their tables 64b98f0 and 64ba1b0 point at 5a935e0
and 5a92c00. Both use the future at +38 and poll 5a645e0. Its initial
state selects 5a64608, finds the greeting at +98 and sends through
58619b0, 4e49fc0, 58238a0 and 5820410. The signed displacements in
935bb4 select the byte stores shown above. 5a646f9 calls 5ab6ce0.

The success path moves send_abci from +2206 to stack +26 then +2f0 in
the future. Seven bounded copies rebase the byte to +1278, checked at
2ad2985. On the zero path the b0-byte Arc allocation has two initial
counts of one and a greeting at +10. The other path takes a pointer from
the state supplier. The common pointer goes to +1210. The ordinary send
at 2ad2cb4 reaches 2b7a140, 2700cc0, 232b860 and
[2cd6de0](../RE-017-node115-greeting-encoder-source/). Its 60be64 entry 3
leads to the live store. The [outbound connector](../RE-012-node115-gossip-outbound-candidates/)
independently decodes these wire values.

## Reproduce

From the repository root with Python 3.14.10, Capstone 5.0.7 and Rust 1.95.0:

```sh
d=work/runtime-gossip-115
p=research/work-items/RE-012-node115-gossip-listener-replies
python3 -B "$p/verify.py"
export CARGO_TARGET_DIR="$PWD/$d/target" CARGO_BUILD_JOBS=2 TMPDIR=/dev/shm
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml \
  --lib --test cli_and_workspace --test gossip_override --test e2e_node_runtime
```

The verifier decodes 24 complete FDEs and records 763 selected instructions,
47 references, seven relocation slots and seven jump entries. Flipping one
bit in each byte of the seven entries produces 28 rejected controls.
The adapter handles the one exchange synchronously. The caller owns the
stream, supplies verification and state, and retains an admitted claim
until disconnect. The native rejection task is asynchronous. Timer wakes,
cancellation, telemetry, state production, subsequent EVM data, the sibling
handler's state selection and deployed peer compatibility remain open.
No standalone Rust monomorphization was compared to the native poller.
No mask, byte credit, helper closure, ELF identity or progress gate is
claimed. What supplies the state greeting and its companion data at 4fba2f0?
