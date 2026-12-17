# RE-008 #3926 · Timeout row payload lifetime

Linux AMD64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Tested on a9c19473ef9576689483f4613553c7abb11752a4 plus this patch.

## Evidence

- Change types: non-ui
- Test results: 38 caller tests passed. The focused test passed in both profiles.
- Proof of change: The prior [lane](../RE-008-node115-block-certificate-caller/timeout-lane/README.md)
  reduced normal outcomes only. TimeoutRow::replay_timeout_payload in
  src/node115-certificate-caller/src/timeout_lane.rs now exposes one row's
  transient bytes, allocation failure and observable cleanup order before
  reduction. The existing logical lane remains unchanged.
- Runtime logs: [Static trace and offline Rust tests](offline.log).
  The two mutations fail inside the structural checks after digest validation.

From repository root run

```sh
p=research/work-items/RE-008-node115-part-consensus-08-proof
python3 "$p/verify.py"
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-certificate-caller/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Observations

The verifier reads the raw zPLR CIE and PC-relative FDE fields. Calls at
0x564c1a0 and 0x564c520 both reach [0x5942cc0,0x5942db9), 249 bytes.
On null from the size-56 call the branch at 0x5942d04 passes (8,56)
to 0x141e251, whose FDE ends with an indirect call and no return.
Otherwise the stores at 0x5942d16..0x5942d2f cover offsets 0..51.
Four bytes remain untouched. The descriptor at rsp+16 contains 2 and
the pointer. RDX advances eight bytes past the value, RSI retains the
key pointer and RCX comes from the captured context.

The LSDA at 0x3d8dd0 covers the verifier call to 0x57e8bd0 with
[+133,+150), landing +222, action 0. The second entry covers the
remaining 99 bytes with no landing pad. The normal path writes byte
zero (9 for AL zero, 46 otherwise) before calling 0x635de30. The
landing pad saves RAX in RBX, calls the same target with the same
(R14,56,0), then forwards RBX in RDI to _Unwind_Resume. It bypasses
the output store. Flipping bit zero at 0x3d8dd7 redirects the landing
inside an instruction. The same flip at 0x5942dad changes the release
slot displacement. Both corrupt copies are rejected.

## Interpretation and limits

Interpret the shared call as release and the null path as terminal
allocation error using the caller and helper shapes. The static path
walk uses these terminal assumptions and supplied verifier outcomes.
The Rust test checks all 56 payload bytes and 72 slot bytes with
synthetic sentinels and propagates a real Rust unwind token. The high
AL case probes the selector without claiming that a native boolean
producer emits 128. Padding is initialized for observation only.
The existing nested-certificate decision and varint writer remain
the crate's direct dependencies. The callback captures any stake
context. No allocator internals, real signature processing, native
exception runtime, parallel cancellation or compiler identity proved.
No captured execution, normalization, registered bytes or gate change.
