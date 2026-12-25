# RE-005 #3917 Bridge invalidation cleanup after encoder entry

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at e689f12d47e9c44a79a058734103ae30ff340c8b. MIT Rust with local
fixtures adapted from encoder-return and construction-unwind.

## Reproduce

Repository root, Python 3.12 with assertions, Rust 1.95.0 and default
linker. Synthetic memory and offline interpretation only. No captured
execution. The log records hashes at this revision.

~~~sh
d=research/work-items/RE-005-node115-bridge-request-abi-layout
p=$d/invalidation-encoder-unwind
bash "$p/run.sh" >work/u2
cmp "$p/offline.log" work/u2
sha256sum -c "$p/MANIFEST.sha256"
for opt in '' --release; do
  cargo +1.95.0 test --offline --locked --manifest-path src/node115-bridge-request-abi/Cargo.toml $opt
done
for x in token-storage unwind-cleanup native-array encoder-handoff encoder-return construction-unwind; do
  bash "$d/invalidation-$x/run.sh" >"work/reg-$x"
done
~~~

## Evidence

Change types: non-ui
Test results: Both opt 0 and 3 equal 72/72 traces. Two identical logs and five detected corruptions.
Proof of change: The previous successful return loop could only start at token zero. EncoderUnwind and unwind_encoder_input in src/node115-bridge-request-abi/src/invalidation.rs now distinguish four resume states.
Runtime logs: [FDE bytes, LSDA, call targets, ordered releases and controls](offline.log) and [focused regressions](regression.txt).

ELF call 0x4526c36 enters [0x44e6c40,0x44e6de4). LSDA at
0x33cbc0 selects 0x44e6d5a for call 0x44e6cfd through slot
0x64e0140. The stack header goes to [0x44e3500,0x44e35c0).
It drops all three tokens via 0x44e352d then releases capacity
times 40. In contrast the loop call 0x44e6d1d selects 0x44e6d8a.
R15 already points to the successor. R12 decrements before each
test, leaving two, one or zero visits via 0x44e6d9c. The final
120-byte release is shared with construction failure. Check the
exception forwarded at 0x44e6ddf to 0x63f0a50 on every path.

## Comparison and limits

Inject at the calling instruction with the caller's saved state.
Record prior frees separately. Compare input clone release and the
entire post-injection release sequence by address and byte count
without masks. Rust uses the constructed snapshot and skips earlier
owners. The target also checks visits to [0x3d8fae0,0x3d8fc71)
including nested payloads and the scalar with no release. Vary count
0, 1, 2, 7, 17, 32 and zero, exact or spare label capacity. Mutate
outer stride, fixed release size, label displacement, nested stride
and remaining-loop condition in separate interpreter runs.

Conditional on propagation. Excludes the throwing callee's internal
cleanup, second exceptions, allocator behavior and actual panic
policy. No compiled-window registration or gate claim. Next follow
the encoder's own cleanup from 0x169e350 to its resume boundary.

21 tests passed per profile. On the synced base make verify passed.
make catalogue-check again reported stale research/catalogue/components.json.
The unrelated src/node115-dex-registry-l1map-option-keys appears in
research/components.json line 709 only. No shared file edits.
