# RE-009 #3923 · ABCI startup hardfork version handoff

Component `abci`, worker part-abci-01. Linux x86-64 node #115 only,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 1ea8993f74015a72e62f4db038bac89fd5754044. Independent Rust in
`src/node115-abci/src/state.rs` with the existing Cargo.lock and path dependencies.
The base equality helper accepted two resolved words. It could neither
short-circuit a failed metadata read nor render the native diagnostic.
The new startup entry point wraps that helper and leaves the distinct
snapshot upgrade check unchanged.

## Reproduce

From the checkout root with the authenticated FDE index, Python 3.12.3,
Capstone 5.0.7, pyelftools 0.32 and rustc 1.95.0 (59807616e), run

```sh
make doctor
make verify
p=research/work-items/RE-009-node115-part-abci-01-proof
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-abci/Cargo.toml
python3 "$p/verify.py" >work/abci-01-replay.txt
diff -u "$p/offline.txt" work/abci-01-replay.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: 181 passed, 0 failed, 1 ignored (opt-in host LZ4). The verifier
checks four indexed extents against signed PC-relative initial locations
and ranges in .eh_frame, decodes their full byte counts and checks focused
normal-flow edges. Six Rust observations match the static projection.
Two in-memory corruptions independently fail operand checks after the SHA
check, JNE to JE at 0x595b10b and second argument displacement 8 to 0 at
0x595b12a. The initial verifier assumed positive RIP offsets and failed
on the caller prefix. Signed displacement handling fixed that assumption.

Proof of change: ELF virtual addresses below. Both 0x2af07ba and 0x2cbc535
call through RELATIVE slot 0x64e7468 into 0x595aff0 (432 bytes, 91
instructions). They pass [r14+0x18] in RSI and the byte [rbx+0x22] in EDI.
Both branch on nonzero RAX to blocks referencing 0x43bcbc. Zero falls
through to the 0x3b8-byte transfer path. The metadata key resolves through
0x64b6818. NEG overflow at 0x595b060 returns the first payload immediately.
Otherwise 0x50d9c50 receives the saved byte and zero ECX. Tag 1 forwards
the second payload through cleanup. Equality clears R14, mismatch calls
0x5966e00, and both paths clean up at 0x595b149.

The earlier RE-009-node115-lthash-homomorphic-and-hardfork-version
description reverses the operands. RSI saved in RBX is stored at [rsp],
whose address is argument zero. Resolver +0x30 becomes [rsp+8], argument
one. The two length-prefixed spans at 0x431d79 name them state and expected
respectively. Both formatter slots resolve to 0x1689420, whose qword load,
unsigned comparison, multiplication and decimal pair table support unsigned
decimal rendering. This ordering matters for the two unequal boundary cases.

Runtime logs: [offline.txt](offline.txt) records raw selected instructions,
FDE hashes, relocations and the Rust test output. Only local source tests ran.

## Inferences and limits

Metadata and resolver errors are modeled as separate Rust variants based on
the two bypass edges. Their payloads are synthetic. The resolver's fourth
argument models the observed zero register, with its native type unresolved.
The outer prefix is observed, while plain Display forwarding is inferred.
Native error decoration, metadata parsing, resolver internals, unwind
behavior and asynchronous startup integration remain open. No target execution,
compiler identity comparison, masks, byte registration or gate request.
Next trace 0x50d9c50 success writes to result +0x30.
