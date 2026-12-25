# RE-005 #3917 Bridge invalidation encoder internal cleanup

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on 14d534a833698b56c584e9e13c5a01e25bcde84c. Independent MIT Rust in
src/node115-bridge-request-abi/src/invalidation.rs.

## Reproduce

From repository root with Python 3.12 assertions, rustc 1.95.0 default
linker and local locked Cargo dependencies. Static interpreter only for
the target. Only synthetic fixtures and rebuilt Rust execute.

~~~sh
d=research/work-items/RE-005-node115-bridge-request-abi-layout
p=$d/invalidation-layout-unwind
bash "$p/run.sh" >work/layout2
cmp "$p/offline.log" work/layout2
sha256sum -c "$p/MANIFEST.sha256"
for opt in '' --release; do
  cargo +1.95.0 test --offline --locked --manifest-path src/node115-bridge-request-abi/Cargo.toml $opt
done
for x in construction-unwind encoder-unwind encoder-return; do
  bash "$d/invalidation-$x/run.sh" >"work/layout-$x"
done
~~~

## Evidence

Change types: non-ui
Test results: Two identical builds/replays at opt 0 and 3, each matching 30/30 traces. Four corruptions detected. [Regression results](regression.txt).
Proof of change: Prior unwind_encoder_input starts in the caller. New unwind_layout models the callee before propagation to that caller.
Runtime logs: [Tool versions, input hashes, FDE bytes, LSDA, detached inputs, address/size traces and mutations](offline.log).

ELF VA 0x44e6cfd reaches 0x169e350 through relocated slot
0x64e0140. Actual normalized tags are 2,4,0 with zero to 32 class
zero children sampled. LSDA 0x18d46c sends both sizing calls to
0x169e57e. The writer at 0x169e445 instead enters 0x169e51d and
releases 32 times the capacity before descriptor cleanup. Capacity
is 192 + 32 per message. For example the empty array takes 6144 bytes.
The flatten call at 0x169e49d enters 0x169e580 without that release,
consistent with transfer of ownership. These paths call 0x169dbf0
to release nonempty child storage then 96 outer bytes and resume
at 0x169e590. An exception at 0x169e4c6 enters 0x169e53d, visits
only the remaining scalar at +64, releases 96 and resumes at
0x169e573. Both pass the original exception to 0x63f0a50.

## Comparison and limits

Inject at each call before entering the callee, using actual saved
state. Compare ordered release pointers and byte counts without masks.
Mutations change three release multipliers and the descriptor ownership
mask. No claim for throwing helper internals, second exceptions, panic
policy, arbitrary layouts, compiled identity, registrations or gates.
Next compare checked aggregate sizes before allocation. On this base
make doctor and make verify passed. make catalogue-check reported stale
research/catalogue/byte-coverage.json. Shared records unchanged.
