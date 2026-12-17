# RE-005 #3917 bridge nested withdrawal result

Before, take stopped at the removed 72-byte image. take_selected now
projects the nested normal result tag for valid flat rings with supplied
physical backing slots. One test joins both removals to the finished
update via finish. A second covers skip, miss, invalid fixture geometry,
tree boundaries and the post-removal nonempty stop.

## Observations

See withdrawal-rows for outer removal. The first wrapper copies its
result to rsp+160, the second to rsp+112. An odd byte at image +0 or
+32 respectively bypasses selection with zero. Otherwise the first
uses a key at +8 and descriptor at +40. The second uses a key at
+33 and descriptor at +0. Each search is called twice including cleanup.
0x45541a0 uses memcmp on twenty bytes at key+8 and breaks ties with
unsigned qwords at key+0. 0x455b110 compares all 32 bytes. The replay
checks ten GOT references and the preceding linear EDX width loads.
It retains both complete wrapper and search FDE disassemblies. Sixteen
one-bit edits fail the selected instruction and call checks.

The first search in each wrapper leaves zero on a miss or out-of-range
index. A hit wraps head plus index and scales by 96. The value begins
at +32. Its second descriptor starts at +64 with length at +88.
Flat zero length forces both spans empty at 0x368a179 or 0x3689ae1.
0x368a1f4 and 0x3689b4d then fall through to ECX = 1. The saved qword
at rsp+240 or rsp+296 becomes the first output word after cleanup.
The enclosing caller conditionally invokes 0x3935fe0 on result+8.

## Inference and limits

With valid spans and a non-null backing pointer, a nonempty first
or second span selects a nonzero pointer via conditional moves, leading
to UD2 at 0x368a500 or 0x3689f45. Nonempty denotes this static boundary
only. No claim that a valid request reaches it. The synthetic tests
do not execute native code. Tree and storage errors are local stops.
Backing images must correspond to the removed row and have unique
sorted keys. Allocation, repeated lookup during cleanup, remaining
result lanes, unwind and native ownership are open. Next trace the
0x3935fe0 payload disposal and the second search's cleanup edges.

make verify passed at 58ca7c6b2033ef12a85c25284f35123ab51ae467.
make catalogue-check there and on the base below exited 2 with
"Stale catalogue: README.md; run make catalogue". Shared README unchanged.

## Reproduce

Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
based on d9bb0b177ac545e5c77280e26420aabd3a91d4c0. From repository root with src/bridge/Cargo.lock

~~~sh
python3 research/work-items/RE-005-node115-bridge-request-mutation/withdrawal-selection/replay.py
cargo test --locked --offline --manifest-path src/bridge/Cargo.toml -- --test-threads=1
cargo test --locked --offline --manifest-path src/bridge/Cargo.toml --release -- --test-threads=1
(cd research/work-items/RE-005-node115-bridge-request-mutation/withdrawal-selection && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Test results: Both profiles passed. See offline.log for versions, ELF VAs (.text file offset VA minus 4096), FDEs, Capstone x86-64 bytes and negative controls.
- Runtime logs: offline.log contains static checks and offline Rust tests only.
- Proof of change: src/bridge/src/state.rs and src/bridge/tests/withdrawal_selection.rs implement and exercise the bounded behavior above. No captured execution, compiled Rust identity, window registration or gate claim.
